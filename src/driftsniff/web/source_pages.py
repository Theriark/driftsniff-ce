"""The read side of the sources pages: the source list, the source page and its panels.

``SourcePages.listing`` and ``SourcePages.detail`` run the queries of this module on one read
connection and return plain values that ``sources/list.html`` and ``sources/detail.html`` print.
The status and the drift line of a source come from ``driftsniff.web.dashboard.source_overview``,
so a source reads the same here as on the start page.

The coverage panel has one row per resource the type reads (for a push source: per resource it
declared), in the order the collector reads them, followed by any stored row of a resource that
is no longer in that list. A stored row is shown exactly as the run pipeline wrote it (status,
object count, last good read, stale since); a resource the admin turned off says so, and one that
no run has read yet says that. For Xen Orchestra the values XO itself never returns are named
under the label hidden by XO (``hidden_by_xo`` of the type table).

Nothing here reads a credential: ``SourceView`` only says whether one is stored.
"""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from functools import cache
from typing import Any, Final
from urllib.parse import urlencode

import sqlalchemy as sa

from driftsniff.collectors.checkmk.resources import RESOURCES as CHECKMK_RESOURCES
from driftsniff.collectors.grafana.resources import RESOURCES as GRAFANA_RESOURCES
from driftsniff.collectors.homeassistant.resources import RESOURCES as HOMEASSISTANT_RESOURCES
from driftsniff.collectors.portainer.resources import RESOURCES as PORTAINER_RESOURCES
from driftsniff.collectors.prometheus.resources import RESOURCES as PROMETHEUS_RESOURCES
from driftsniff.collectors.proxmox.resources import RESOURCES as PROXMOX_RESOURCES
from driftsniff.collectors.qnap.resources import RESOURCES as QNAP_RESOURCES
from driftsniff.collectors.redfish.resources import RESOURCES as REDFISH_RESOURCES
from driftsniff.collectors.synology.resources import RESOURCES as SYNOLOGY_RESOURCES
from driftsniff.collectors.tls import MODE_VERIFY, OPTION_TLS_MODE
from driftsniff.collectors.truenas.resources import RESOURCES as TRUENAS_RESOURCES
from driftsniff.collectors.unifi.resources import RESOURCES as UNIFI_RESOURCES
from driftsniff.collectors.unifi_protect.resources import RESOURCES as PROTECT_RESOURCES
from driftsniff.collectors.xo.client import entered_expiry, expiry_is_near
from driftsniff.collectors.xo.resources import COLLECTIONS as XO_COLLECTIONS
from driftsniff.collectors.zabbix.resources import RESOURCES as ZABBIX_RESOURCES
from driftsniff.db.engine import Database
from driftsniff.db.tables import objects, resource_coverage, runs, sources
from driftsniff.rules.loader import load_rules
from driftsniff.sources.probe import ProbeFactory, ProbeResult, ProbeRow
from driftsniff.sources.service import (
    OPTION_CREDENTIAL_EXPIRES_ON,
    OPTION_PUSH_FIELDS,
    OPTION_RESOURCES_OFF,
    SourceService,
    SourceView,
    interval_of,
)
from driftsniff.web.dashboard import (
    SOURCE_TYPE_LABELS,
    STATE_TOKEN_EXPIRING,
    STATE_UNSUPPORTED,
    STATUS_TEXT,
    DriftRow,
    SourceHealth,
    parse_stamp,
    resource_label,
    source_overview,
    source_type_label,
)
from driftsniff.web.templating import number, sentence

RECENT_RUNS: Final = 8
TLS_MODE_LABELS: Final = {
    "verify": "Verify with the system trust store",
    "ca_file": "Verify with your own CA bundle",
    "pinned": "Pinned certificate",
    "insecure": "Insecure, certificate checks off",
}
CREDENTIAL_LABELS: Final = {
    "unifi": "API key",
    "xo": "Authentication token",
    "portainer": "Access token",
    "qnap": "Password",
    "synology": "Password",
    "truenas": "API key",
    "proxmox": "API token (user@realm!tokenid=secret)",
    "homeassistant": "Long-lived access token",
    "redfish": "Password",
    "grafana": "Service account token",
    "prometheus": "Bearer token or password",
    "zabbix": "API token",
    "checkmk": "Automation secret",
    "unifi_protect": "API key",
}
STATUS_OK: Final = "200"
STATUS_FORBIDDEN: Final = "403"
STATUS_NOT_FOUND: Final = "404"
COVERAGE_OFF: Final = "off"
COVERAGE_NEVER: Final = ""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def resources_of(source_type: str, options: Mapping[str, object]) -> tuple[str, ...]:
    """The resources a source of ``source_type`` reads, in the order its collector reads them.

    A push source reads what it declared (``push_fields``), in name order.
    """
    if source_type == "unifi":
        return tuple(resource.name for resource in UNIFI_RESOURCES)
    if source_type == "xo":
        return tuple(XO_COLLECTIONS)
    if source_type == "portainer":
        return tuple(resource.name for resource in PORTAINER_RESOURCES)
    if source_type == "qnap":
        return QNAP_RESOURCES
    if source_type == "synology":
        return tuple(resource.name for resource in SYNOLOGY_RESOURCES)
    if source_type == "truenas":
        return tuple(resource.name for resource in TRUENAS_RESOURCES)
    if source_type == "grafana":
        return tuple(resource.name for resource in GRAFANA_RESOURCES)
    if source_type == "prometheus":
        return tuple(resource.name for resource in PROMETHEUS_RESOURCES)
    if source_type == "unifi_protect":
        return tuple(resource.name for resource in PROTECT_RESOURCES)
    if source_type == "checkmk":
        return tuple(resource.name for resource in CHECKMK_RESOURCES)
    if source_type == "homeassistant":
        return tuple(resource.name for resource in HOMEASSISTANT_RESOURCES)
    if source_type == "proxmox":
        return tuple(resource.name for resource in PROXMOX_RESOURCES)
    if source_type == "redfish":
        return REDFISH_RESOURCES
    if source_type == "zabbix":
        return tuple(resource.name for resource in ZABBIX_RESOURCES)
    declared = options.get(OPTION_PUSH_FIELDS)
    return tuple(sorted(declared)) if isinstance(declared, dict) else ()


def resources_off(options: Mapping[str, object]) -> frozenset[str]:
    """The resources the admin turned off for a source."""
    value = options.get(OPTION_RESOURCES_OFF)
    if not isinstance(value, list):
        return frozenset()
    return frozenset(str(name) for name in value)


@cache
def _hidden_by_xo() -> dict[str, tuple[str, ...]]:
    tables = load_rules().type_tables
    return {name: tuple(sorted(table.hidden_by_xo)) for name, table in tables.items()}


def hidden_by_xo(source_type: str, resource: str) -> tuple[str, ...]:
    """The fields of an XO resource that Xen Orchestra itself never returns in clear."""
    if source_type != "xo":
        return ()
    return _hidden_by_xo().get(resource, ())


def expiry_date(options: Mapping[str, object]) -> date | None:
    """The credential expiry date the admin entered, or None."""
    value = options.get(OPTION_CREDENTIAL_EXPIRES_ON)
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def credential_expiring(state: str, options: Mapping[str, object], now: datetime) -> bool:
    """Whether the credential is expiring: the stored state says so, or the entered date does."""
    if state == STATE_TOKEN_EXPIRING:
        return True
    return expiry_is_near(entered_expiry(expiry_date(options)), now)


def interval_text(seconds: int) -> str:
    """How often a source is checked, in words."""
    if seconds % 60 == 0:
        minutes = seconds // 60
        return "Every minute" if minutes == 1 else f"Every {minutes} minutes"
    return f"Every {seconds} seconds"


@dataclass(frozen=True, slots=True)
class Badge:
    """A flag of a source next to its status: insecure TLS, unsupported or credential expiring."""

    kind: str
    text: str


def badges_of(
    health: SourceHealth, state: str, options: Mapping[str, object], now: datetime
) -> tuple[Badge, ...]:
    """The flags of a source; a flag that is already its status is not repeated."""
    found: list[Badge] = []
    if health.insecure:
        found.append(Badge("insecure", "Insecure TLS"))
    if state == STATE_UNSUPPORTED and health.kind != "unsupported":
        found.append(Badge("unsupported", "Unsupported version"))
    if credential_expiring(state, options, now) and health.kind != "warn":
        found.append(Badge("warn", "Credential expiring"))
    return tuple(found)


@dataclass(frozen=True, slots=True)
class SourceRow:
    """One row of the source list."""

    health: SourceHealth
    status_text: str
    type_label: str
    last_attempt: datetime | None
    badges: tuple[Badge, ...]
    driftline: DriftRow


@dataclass(frozen=True, slots=True)
class SourceListing:
    now: datetime
    rows: tuple[SourceRow, ...]


# ---- the filter and the order of the source list --------------------------------

# The columns the list sorts by, each in the order a reader looks for first.
SOURCE_SORTS: Final = ("name", "status", "last", "version")
# worst first: the sources that need a look lead the status order
_HEALTH_ORDER: Final = ("failing", "partial", "stale", "unsupported", "warn", "open", "ok")
DISABLED: Final = "disabled"


@dataclass(frozen=True, slots=True)
class SourceQuery:
    """The kind, the status and the order of the source list, from its query string."""

    source_type: str = ""
    health: str = ""
    sort: str = "name"

    @classmethod
    def from_params(cls, params: Mapping[str, str]) -> "SourceQuery":
        """Unknown values are dropped, so a stale or hand-made link still shows the list."""
        source_type = params.get("type", "")
        health = params.get("status", "")
        sort = params.get("sort", "name")
        return cls(
            source_type if source_type in SOURCE_TYPE_LABELS else "",
            health if health in STATUS_TEXT or health == DISABLED else "",
            sort if sort in SOURCE_SORTS else "name",
        )

    def href(self, **changes: str) -> str:
        """The list address with ``changes`` applied; defaults are left out of the address."""
        values = {"type": self.source_type, "status": self.health, "sort": self.sort} | changes
        pairs = {key: value for key, value in values.items() if value and value != "name"}
        return "/sources" + (f"?{urlencode(pairs)}" if pairs else "")

    def keeps(self, row: SourceRow) -> bool:
        if self.source_type and row.health.type != self.source_type:
            return False
        if self.health == DISABLED:
            return not row.health.enabled
        if self.health:
            return row.health.enabled and row.health.kind == self.health
        return True


def _sort_key(sort: str) -> Callable[[SourceRow], tuple[Any, ...]]:
    def name(row: SourceRow) -> str:
        return row.health.name.casefold()

    if sort == "status":
        return lambda row: (
            not row.health.enabled,
            _HEALTH_ORDER.index(row.health.kind) if row.health.kind in _HEALTH_ORDER else 99,
            name(row),
        )
    if sort == "last":
        # newest first; a source never checked goes last
        return lambda row: (
            row.last_attempt is None,
            -(row.last_attempt.timestamp() if row.last_attempt else 0),
            name(row),
        )
    if sort == "version":
        return lambda row: (*version_order(row.health.version), name(row))
    return lambda row: (name(row),)


def version_order(version: str | None) -> tuple[bool, bool, tuple[int, ...], str]:
    """The sort key of a reported version: by its numbers (2.21.4 before 12.2.1); a version that
    does not start with a number, and none reported, go last."""
    text = (version or "").strip()
    numbered = text[:1].isdigit()
    numbers = tuple(int(part) for part in re.findall(r"\d+", text)) if numbered else ()
    return (not text, not numbered, numbers, text.casefold())


def query_rows(rows: Sequence[SourceRow], query: SourceQuery) -> tuple[SourceRow, ...]:
    """The rows the filter keeps, in the chosen order."""
    return tuple(sorted((row for row in rows if query.keeps(row)), key=_sort_key(query.sort)))


def type_options(rows: Sequence[SourceRow]) -> list[dict[str, str]]:
    """Any kind, then the kinds this installation has, by their label."""
    present = sorted({row.health.type for row in rows}, key=source_type_label)
    return [{"value": "", "label": "Any kind"}] + [
        {"value": kind, "label": source_type_label(kind)} for kind in present
    ]


def status_options() -> list[dict[str, str]]:
    return (
        [{"value": "", "label": "Any status"}]
        + [{"value": kind, "label": STATUS_TEXT[kind]} for kind in _HEALTH_ORDER]
        + [{"value": DISABLED, "label": "Disabled"}]
    )


@dataclass(frozen=True, slots=True)
class CoverageRow:
    """One resource of the coverage panel.

    ``status`` is the stored ``last_status`` (``200``, ``403``, ``404``, ``error`` or another HTTP
    status), ``off`` for a resource turned off, or empty when no run has read it yet.
    ``object_count`` is None when there is no stored row.
    """

    resource: str
    label: str
    status: str
    kind: str
    text: str
    note: str
    object_count: int | None = None
    last_ok_at: datetime | None = None
    stale_since: datetime | None = None
    hidden_by_xo: tuple[str, ...] = ()


def _stamp_or_none(value: object) -> datetime | None:
    return None if value is None else parse_stamp(str(value))


def coverage_row(
    source_type: str, resource: str, stored: Any | None, *, turned_off: bool
) -> CoverageRow:
    """The coverage panel row of ``resource`` from its stored row (or none)."""
    label = resource_label(resource)
    hidden = hidden_by_xo(source_type, resource)
    if stored is None:
        if turned_off:
            return CoverageRow(
                resource, label, COVERAGE_OFF, "open", "Off", "Turned off for this source.", None
            )
        # a push source is never read: the sender brings the resource, so say what is missing
        if source_type == "push":
            text, note = "Not pushed yet", "No push has carried this resource yet."
        else:
            text, note = "Not read yet", "No run has read this resource yet."
        return CoverageRow(resource, label, COVERAGE_NEVER, "open", text, note, hidden_by_xo=hidden)
    status = str(stored.last_status)
    last_ok = _stamp_or_none(stored.last_ok_at)
    stale = _stamp_or_none(stored.stale_since)
    count = int(stored.object_count)
    if status == STATUS_OK:
        kind, text, note = "ok", "Answered", ""
    elif status == STATUS_FORBIDDEN:
        kind, text = "stale", "No permission (403)"
        note = "The credential may lack a permission. The last good data is kept."
    elif status == STATUS_NOT_FOUND:
        kind, text = "unsupported", "Not on this version (404)"
        note = "Not available on this version of the system."
    else:
        kind = "failing"
        text = _failed_text(status)
        note = "The last read failed. The last good data is kept."
    if turned_off:
        note = f"Turned off for this source. {note}".strip()
    return CoverageRow(resource, label, status, kind, text, note, count, last_ok, stale, hidden)


def _failed_text(status: str) -> str:
    """The badge of a failed read: its status code in brackets, never a bare "HTTP 500"."""
    return f"Failed ({status})" if status.isdigit() else "Failed"


def coverage_rows(
    source_type: str, options: Mapping[str, object], stored: Sequence[Any]
) -> tuple[CoverageRow, ...]:
    """The coverage panel: every resource of the type, then the stored rows of any other one."""
    by_resource = {str(row.resource): row for row in stored}
    off = resources_off(options)
    names = list(resources_of(source_type, options))
    names += sorted(name for name in by_resource if name not in names)
    return tuple(
        coverage_row(source_type, name, by_resource.get(name), turned_off=name in off)
        for name in names
    )


def probe_row(source_type: str, row: ProbeRow) -> CoverageRow:
    """A row of a test connection, in the words of the coverage panel; nothing is stored."""
    label = resource_label(row.resource)
    hidden = hidden_by_xo(source_type, row.resource)
    count: int | None = row.object_count
    if row.status == STATUS_OK:
        kind, text, note = "ok", "Answered", ""
    elif row.status == STATUS_FORBIDDEN:
        kind, text = "stale", "No permission (403)"
        note = "The credential may lack a permission for this resource."
    elif row.status == STATUS_NOT_FOUND:
        kind, text = "unsupported", "Not on this version (404)"
        note = "Not available on this version of the system."
        count = None
    else:
        kind = "failing"
        text = _failed_text(row.status)
        note = "The read failed."
        count = None
    if row.error_text and row.status != STATUS_OK:
        note = sentence(row.error_text)
    return CoverageRow(row.resource, label, row.status, kind, text, note, count, None, None, hidden)


def probe_rows(source_type: str, result: ProbeResult | None) -> tuple[CoverageRow, ...]:
    """The rows of a test connection result (none without a result)."""
    if result is None:
        return ()
    return tuple(probe_row(source_type, row) for row in result.rows)


@dataclass(frozen=True, slots=True)
class RunEntry:
    """One entry of the recent runs of a source: a dot, the outcome in words and the time."""

    dot: str
    text: str
    when: datetime


def run_entry(row: Any) -> RunEntry:
    """A run record in words; a failed or partial run gets the alert dot."""
    detail = row.error_summary or row.error_class or "no detail recorded"
    status = row.status
    when = parse_stamp(str(row.finished_at or row.started_at))
    if status is None:
        return RunEntry("", "Running", when)
    if status == "ok":
        count = int(row.object_count)
        noun = "object" if count == 1 else "objects"
        return RunEntry("run", f"OK, {number(count)} {noun}", when)
    words = {"partial": "Partial", "failed": "Failed", "skipped": "Skipped"}
    dot = "" if status == "skipped" else "alert"
    return RunEntry(dot, f"{words.get(str(status), str(status))}: {detail}", when)


@dataclass(frozen=True, slots=True)
class SourceDetail:
    """Everything the source page shows about one source."""

    now: datetime
    view: SourceView
    health: SourceHealth
    status_text: str
    last_attempt: datetime | None
    badges: tuple[Badge, ...]
    driftline: DriftRow
    coverage: tuple[CoverageRow, ...]
    runs: tuple[RunEntry, ...]
    object_count: int
    type_label: str
    interval: str
    tls_mode: str
    tls_label: str
    credential_label: str
    expires_on: date | None
    expiring: bool
    resources_total: int
    resources_off: tuple[str, ...]

    @property
    def polled(self) -> bool:
        return self.view.type in CREDENTIAL_LABELS


_SOURCE_COLUMNS: Final = (
    sources.c.id,
    sources.c.name,
    sources.c.type,
    sources.c.enabled,
    sources.c.last_checked_at,
    sources.c.controller_version,
    sources.c.state,
    sources.c.options,
)


class SourcePages:
    """The reads of the sources pages, and the services the pages act through.

    ``service`` makes every change (create, update, enable, disable, delete, sender key).
    ``probe_factory`` builds the collector of a test connection; None means the test is not
    available on this installation (``serve`` has no collector factory yet).
    ``known_resources`` are the resource types that have a type table; the form of a push source
    refuses any other (None skips that check).
    """

    def __init__(
        self,
        database: Database,
        service: SourceService,
        *,
        probe_factory: ProbeFactory | None = None,
        clock: Callable[[], datetime] = _utc_now,
        known_resources: frozenset[str] | None = None,
    ) -> None:
        self._db = database
        self.service = service
        self.probe_factory = probe_factory
        self._clock = clock
        self.known_resources = known_resources

    def now(self) -> datetime:
        return self._clock()

    def listing(self) -> SourceListing:
        """Every source in name order with its status, flags, last attempt and drift line."""
        now = self._clock()
        with self._db.read() as connection:
            rows = connection.execute(sa.select(*_SOURCE_COLUMNS).order_by(sources.c.name)).all()
            health, lines = source_overview(connection, rows, now)
        result = tuple(
            SourceRow(
                health=state,
                status_text=state.status_text,
                type_label=source_type_label(state.type),
                last_attempt=state.last_attempt,
                badges=badges_of(state, str(row.state), _options(row), now),
                driftline=line,
            )
            for row, state, line in zip(rows, health, lines, strict=True)
        )
        return SourceListing(now, result)

    def detail(self, source_id: int) -> SourceDetail:
        """The source page of ``source_id``; ``SourceNotFoundError`` when there is none."""
        view = self.service.get(source_id)
        now = self._clock()
        with self._db.read() as connection:
            row = connection.execute(
                sa.select(*_SOURCE_COLUMNS).where(sources.c.id == source_id)
            ).one()
            health, lines = source_overview(connection, [row], now)
            stored = connection.execute(
                sa.select(resource_coverage).where(resource_coverage.c.source_id == source_id)
            ).all()
            recent = connection.execute(
                sa.select(runs)
                .where(runs.c.source_id == source_id)
                .order_by(runs.c.id.desc())
                .limit(RECENT_RUNS)
            ).all()
            count = connection.execute(
                sa.select(sa.func.count())
                .select_from(objects)
                .where(objects.c.source_id == source_id, objects.c.removed_at.is_(None))
            ).scalar_one()
        options = view.options
        mode = str(options.get(OPTION_TLS_MODE, MODE_VERIFY))
        off = resources_off(options)
        return SourceDetail(
            now=now,
            view=view,
            health=health[0],
            status_text=health[0].status_text,
            last_attempt=health[0].last_attempt,
            badges=badges_of(health[0], view.state, options, now),
            driftline=lines[0],
            coverage=coverage_rows(view.type, options, stored),
            runs=tuple(run_entry(run) for run in recent),
            object_count=int(count),
            type_label=source_type_label(view.type),
            interval=interval_text(interval_of(options)),
            tls_mode=mode,
            tls_label=TLS_MODE_LABELS.get(mode, mode),
            credential_label=CREDENTIAL_LABELS.get(view.type, "Sender key"),
            expires_on=expiry_date(options),
            expiring=credential_expiring(view.state, options, now),
            resources_total=len(resources_of(view.type, options)),
            resources_off=tuple(resource_label(name) for name in sorted(off)),
        )


def _options(row: Any) -> Mapping[str, object]:
    return row.options if isinstance(row.options, Mapping) else {}
