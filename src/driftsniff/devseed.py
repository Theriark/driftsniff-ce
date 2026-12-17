"""Test-installation accounts for browser checks.

One account per role (admin, operator, viewer) lets a person sign in to a test installation in a
real browser. The passwords are not made here: the deployment generates them from the ``token24``
entries of ``deploy/dokploy.json`` and hands them to the container as
``DRIFTSNIFF_DEV_<ROLE>_PASSWORD``. The user name of each account is
``DRIFTSNIFF_DEV_<ROLE>_USERNAME``, or the role itself when that is unset. Rules, and why:

- At start-up the application seeds the accounts by itself, but only when all three password
  variables are set and the host of ``DRIFTSNIFF_BASE_URL`` is the Development host named by
  ``DRIFTSNIFF_DEV_HOST_SUFFIX`` (that host, or a name ending in "." and it); unset, never.
  Stage and Production are prepared from the same manifest, so the address, not the presence
  of the variables, decides; their addresses are refused.
- The command ``driftsniff seed-dev-accounts`` does the same on request and additionally needs
  ``DRIFTSNIFF_DEV_SEED=development-only`` in its own environment (nothing in the repository sets
  it). ``--reset-passwords`` puts the configured passwords on accounts that already exist.
- It is safe to run on every start: an account that exists is left alone, so users and data are
  preserved and a second run changes nothing.
- It never adds a second account of a role: when any user already holds the role under another
  name (an installation that has its own admin, operator or viewer), that role is skipped.
  Without this rule the role-named accounts came back beside the installation's own users on
  every start.
- A password is never printed, logged, written to a file or put in an error message.
"""

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final
from urllib.parse import urlsplit

import sqlalchemy as sa
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy.exc import SQLAlchemyError

from driftsniff.config import Settings
from driftsniff.db.engine import Database
from driftsniff.db.tables import audit_events, sessions, users
from driftsniff.web.auth import (
    ACTOR_SYSTEM,
    AuthService,
    PasswordPolicyError,
    UsernameError,
    UsernameRetiredError,
    check_password_policy,
    make_password_hasher,
    normalise_username,
    stamp,
)

MARKER_VARIABLE: Final = "DRIFTSNIFF_DEV_SEED"
MARKER_VALUE: Final = "development-only"
ACTION_CREDENTIALS_RESET: Final = "user.credentials_reset"

# The roles of the product, highest first. The user name of each account comes from
# ``DRIFTSNIFF_DEV_<ROLE>_USERNAME`` and defaults to the role itself; the ``label`` of each entry
# of ``browserAccounts`` in deploy/dokploy.json is the role, its ``email`` the user name.
SEED_ROLES: Final = ("admin", "operator", "viewer")

_LOCAL_HOSTS: Final = ("localhost", "127.0.0.1", "::1")

_LOG = logging.getLogger(__name__)


class DevSeedError(Exception):
    """The seed cannot run or cannot finish; messages never hold a password."""


class DevSeedRefusedError(DevSeedError):
    """The installation is not marked as Development, so nothing was changed."""


@dataclass(frozen=True, slots=True)
class SeedReport:
    """What a run did, by role.

    ``differing`` lists existing accounts whose stored password is not the configured one; they
    are left alone (use ``--reset-passwords``).
    """

    created: tuple[str, ...]
    reset: tuple[str, ...]
    existing: tuple[str, ...]
    differing: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()


def username_for(role: str, env: Mapping[str, str] | None = None) -> str:
    """The user name of a role's test account: its ``_USERNAME`` variable, else the role."""
    configured = "" if env is None else env.get(username_variable_for(role), "")
    return configured.strip().lower() or role


def username_variable_for(role: str) -> str:
    """The environment variable that holds the user name of a role's test account."""
    return f"DRIFTSNIFF_DEV_{role.upper()}_USERNAME"


def usernames_from_env(env: Mapping[str, str]) -> dict[str, str]:
    """The user name of every role, checked against the user name rules; DevSeedError otherwise.

    Two roles may not share a name, so one user can never be seeded as two roles.
    """
    found = {role: username_for(role, env) for role in SEED_ROLES}
    for role, name in found.items():
        try:
            normalise_username(name)
        except UsernameError as error:
            raise DevSeedError(
                f"{username_variable_for(role)} does not meet the user name rules: {error}"
            ) from error
    if len(set(found.values())) != len(found):
        raise DevSeedError("the Development user names must differ between the roles")
    return found


def password_variable_for(role: str) -> str:
    """The environment variable that holds the password of a role's test account."""
    return f"DRIFTSNIFF_DEV_{role.upper()}_PASSWORD"


def is_development_host(settings: Settings, host: str) -> bool:
    """True when ``host`` is the Development host of DRIFTSNIFF_DEV_HOST_SUFFIX or below it."""
    suffix = settings.dev_host_suffix
    host = host.lower()
    return suffix is not None and (host == suffix or host.endswith(f".{suffix}"))


def _check_address(settings: Settings, *, allow_local: bool) -> None:
    host = (urlsplit(settings.base_url).hostname or "").lower()
    if not is_development_host(settings, host) and not (allow_local and host in _LOCAL_HOSTS):
        expected = (
            "DRIFTSNIFF_DEV_HOST_SUFFIX is not set"
            if settings.dev_host_suffix is None
            else f"expected the host {settings.dev_host_suffix} or a name below it"
        )
        raise DevSeedRefusedError(
            f"refused: DRIFTSNIFF_BASE_URL is not a Development address ({expected}"
            f"{'; localhost is allowed' if allow_local else ''})"
        )


def check_development_only(settings: Settings, env: Mapping[str, str]) -> None:
    """The command's guard: the switch must be set and the address a Development one.

    A Development address is the host of DRIFTSNIFF_DEV_HOST_SUFFIX (or a name below it) or
    localhost; otherwise DevSeedRefusedError is raised.
    """
    if env.get(MARKER_VARIABLE, "").strip() != MARKER_VALUE:
        raise DevSeedRefusedError(
            f"refused: this command is for Development only; set {MARKER_VARIABLE}={MARKER_VALUE} "
            "in the Development container (never on Stage or Production)"
        )
    _check_address(settings, allow_local=True)


def check_development_startup(settings: Settings) -> None:
    """The start-up guard: only the DRIFTSNIFF_DEV_HOST_SUFFIX host passes (never localhost)."""
    _check_address(settings, allow_local=False)


def passwords_from_env(env: Mapping[str, str]) -> dict[str, str]:
    """The three configured passwords by role; DevSeedError (naming variables only) otherwise.

    Each password passes the one password rule against the user name its account gets.
    """
    names = usernames_from_env(env)
    found = {role: env.get(password_variable_for(role), "") for role in SEED_ROLES}
    missing = [password_variable_for(role) for role, value in found.items() if not value]
    if missing:
        raise DevSeedError(f"the Development passwords are not configured: {', '.join(missing)}")
    for role, value in found.items():
        try:
            check_password_policy(value, names[role])
        except PasswordPolicyError as error:
            raise DevSeedError(
                f"{password_variable_for(role)} does not meet the password rules: {error}"
            ) from error
    return found


def seed_dev_accounts(
    database: Database,
    passwords: Mapping[str, str],
    *,
    usernames: Mapping[str, str] | None = None,
    reset_passwords: bool = False,
    hasher: PasswordHasher | None = None,
) -> SeedReport:
    """Create the missing test accounts with the configured passwords.

    ``usernames`` maps each role to its account's user name (default: the role itself). An
    account that exists is left alone; with ``reset_passwords`` its password is replaced by the
    configured one, a lock and a disabled flag are cleared and its sessions end. A role that
    another user already holds under a different name is skipped, so the seed never adds a
    second account of a role. The database must be migrated. A user name that exists with
    another role stops the run before any change.
    """
    names = {role: role for role in SEED_ROLES} if usernames is None else dict(usernames)
    hasher = make_password_hasher() if hasher is None else hasher
    auth = AuthService(database, hasher=hasher)
    found = _existing_accounts(database, names)
    held = _held_roles(database)
    for role in SEED_ROLES:
        row = found.get(role)
        if row is not None and row[1] != role:
            raise DevSeedError(f"the user {names[role]} exists with another role; not changed")
    created: list[str] = []
    reset: list[str] = []
    existing: list[str] = []
    differing: list[str] = []
    skipped: list[str] = []
    for role in SEED_ROLES:
        row = found.get(role)
        if row is None and role in held:
            skipped.append(role)
        elif row is None:
            try:
                auth.create_user(names[role], passwords[role], role)
            except UsernameRetiredError as error:
                raise DevSeedError(
                    f"{username_variable_for(role)} names a deleted user; choose another name"
                ) from error
            except UsernameError as error:
                raise DevSeedError(
                    f"the user {names[role]} appeared while seeding; run it again"
                ) from error
            created.append(role)
        elif reset_passwords:
            _reset_password(database, hasher, row[0], names[role], passwords[role])
            reset.append(role)
        else:
            existing.append(role)
            if not _matches(hasher, row[2], passwords[role]):
                differing.append(role)
    return SeedReport(
        created=tuple(created),
        reset=tuple(reset),
        existing=tuple(existing),
        differing=tuple(differing),
        skipped=tuple(skipped),
    )


def seed_at_startup(
    settings: Settings, env: Mapping[str, str], database: Database
) -> SeedReport | None:
    """Seed the Development accounts when the container is configured for them.

    Returns None without any change or log line when no password variable is set (every
    Production start), and after one warning (variable names only) when the configuration is
    incomplete or the address is not a Development one (Stage). A failure is logged and never
    stops the application from starting; the database must be migrated.
    """
    configured = [role for role in SEED_ROLES if env.get(password_variable_for(role), "")]
    if not configured:
        return None
    try:
        check_development_startup(settings)
        names = usernames_from_env(env)
        report = seed_dev_accounts(database, passwords_from_env(env), usernames=names)
    except DevSeedRefusedError:
        _LOG.warning("development test accounts not seeded: this is not a Development address")
        return None
    except (DevSeedError, SQLAlchemyError) as error:
        _LOG.error("development test accounts not seeded: %s", error)
        return None
    for role in report.created:
        _LOG.info("development test account %s created", names[role])
    for role in report.skipped:
        _LOG.info(
            "development test account for the role %s not created: another user holds it", role
        )
    for role in report.differing:
        _LOG.warning(
            "development test account %s exists with another password than configured; "
            "run `driftsniff seed-dev-accounts --reset-passwords` to replace it",
            names[role],
        )
    if not report.created:
        _LOG.info("development test accounts already exist, unchanged")
    return report


def _existing_accounts(
    database: Database, usernames: Mapping[str, str]
) -> dict[str, tuple[int, str, str]]:
    """The seed accounts that exist, by role: ``(user id, stored role, password hash)``."""
    names = {name: role for role, name in usernames.items()}
    query = sa.select(users.c.id, users.c.username, users.c.role, users.c.password_hash)
    query = query.where(users.c.username.in_(list(names)))
    with database.read() as connection:
        rows = connection.execute(query).all()
    return {
        names[row.username]: (int(row.id), str(row.role), str(row.password_hash)) for row in rows
    }


def _held_roles(database: Database) -> frozenset[str]:
    """The roles some user already holds, disabled users included (they stay that role's)."""
    with database.read() as connection:
        rows = connection.execute(sa.select(users.c.role).distinct()).all()
    return frozenset(str(row.role) for row in rows)


def _matches(hasher: PasswordHasher, stored_hash: str, password: str) -> bool:
    try:
        return hasher.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def _reset_password(
    database: Database, hasher: PasswordHasher, user_id: int, username: str, password: str
) -> None:
    new_hash = hasher.hash(password)
    with database.write() as connection:
        connection.execute(
            sa.update(users)
            .where(users.c.id == user_id)
            .values(password_hash=new_hash, failed_logins=0, locked_until=None, disabled=False)
        )
        connection.execute(sa.delete(sessions).where(sessions.c.user_id == user_id))
        connection.execute(
            sa.insert(audit_events).values(
                at=stamp(datetime.now(UTC)),
                actor=ACTOR_SYSTEM,
                action=ACTION_CREDENTIALS_RESET,
                target=username,
                detail=None,
            )
        )
