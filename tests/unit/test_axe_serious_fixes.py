"""The serious axe findings of the browser journeys, fixed in the product.

- D1 nested-interactive: a drift line with change marks drew its links inside an svg with
  role="img", whose children are presentational, so a screen reader could not reach them
  (Dashboard and Sources list). A strip with links is now a named group and each link names
  itself.
- D2 scrollable-region-focusable: the trend chart wrapper (Dashboard at 1440 and 390 px) and a
  drift strip without links (source page at 390 px) scroll with nothing inside to focus. The
  scroller itself now takes the keyboard focus, as a group named by the chart title.
- D3 color-contrast in the dark scheme: a resting rule faded the background of a button, chip,
  tab or menu entry for 120 ms on a colour scheme change while its text colour switched at
  once, so axe measured light text on a still-light button. Colour transitions now sit on the
  hover rules only.
- Contrast: a muted change item faded to 0.72 opacity and its severity badge fell under the
  4.5 to 1 text minimum; the row is marked out by a dashed left rule in the colour of its
  muted tag and keeps full-strength text. The danger button hover kept the alert red on the
  critical tint, under the minimum in the light theme, and now takes the standard button
  text on the same tint. The lightest replay heat step sat under 3 to 1 against the track it
  is drawn on in both themes, and the counts of the days after the replay cursor were faded
  to a third of their ink; the heat steps of the design token file are now checked against
  the track, and those counts are hidden until the cursor reaches their day.
- The forms round: no text input stated the limit the server enforces and the check interval
  carried no bounds; the credential pair looked like a sign-in to the browser; the delete box
  showed its expected answer as a placeholder; removing the channel or a token fired at
  once; "controller" named every kind of source; the sender-key page showed no example body;
  the narrow table clipped the severity word to nothing; a long word could not wrap in the
  details heading or the ledger; and the fifteen type links wrapped badly below the desktop
  width.

The templates render with synthetic fixture values; nothing here reads a database. The axe
journeys themselves run in the browser e2e job of CI.
"""

import re
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from driftsniff.web.templating import SEVERITY_LABELS, TEMPLATES_DIR, environment

STATIC = Path(TEMPLATES_DIR).parent / "static"
SHEETS = ("app.css", "history.css", "summary-head.css", "settings.css", "replay.css")
# the properties whose fade on a theme change leaves text and background out of step
COLOUR_PROPERTIES = {"all", "background", "background-color", "color"}


class Tree(HTMLParser):
    """Every start tag with its attributes and the tags open around it."""

    VOID = {"area", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"}

    def __init__(self) -> None:
        super().__init__()
        self.open: list[tuple[str, dict[str, str]]] = []
        self.tags: list[tuple[str, dict[str, str], list[tuple[str, dict[str, str]]]]] = []
        self.ids: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        self.tags.append((tag, values, list(self.open)))
        if "id" in values:
            self.ids.add(values["id"])
        if tag not in self.VOID:
            self.open.append((tag, values))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        self.tags.append((tag, values, list(self.open)))
        if "id" in values:
            self.ids.add(values["id"])

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.open) - 1, -1, -1):
            if self.open[index][0] == tag:
                del self.open[index:]
                break

    def find(self, tag: str) -> list[dict[str, str]]:
        return [attrs for name, attrs, _ in self.tags if name == tag]


def parse(html: str) -> Tree:
    tree = Tree()
    tree.feed(html)
    return tree


def render_macro(source: str, **context: Any) -> str:
    return environment().from_string(source).render(**context)


def drift_line(checks: list[dict[str, Any]], short: bool = False) -> str:
    return render_macro(
        '{% from "components/driftline.html" import drift_line %}'
        '{{ drift_line("FIXTURE source", checks, "dl-1", href="/sources/1", meta="m", '
        "short=short) }}",
        checks=checks,
        short=short,
    )


CHANGE: dict[str, Any] = {
    "kind": "change",
    "age": 1.0,
    "severity": "high",
    "summary": "2 objects changed",
    "href": "/changes/7",
}


def assert_no_link_inside_an_image(tree: Tree) -> None:
    """axe nested-interactive: no focusable control inside an element whose role is img."""
    for tag, attrs, ancestors in tree.tags:
        if tag == "a" or "tabindex" in attrs:
            assert all(a.get("role") != "img" for _, a in ancestors), (tag, attrs)


# ---- D1: a drift line with links is a group ---------------------------------------------------


def test_a_drift_line_with_change_links_is_a_group_whose_links_name_themselves() -> None:
    for short in (False, True):
        checks: list[dict[str, Any]] = [
            {"kind": "ok", "age": 2.0},
            CHANGE,
            {"kind": "failed", "age": 0.5},
        ]
        tree = parse(drift_line(checks, short=short))
        assert_no_link_inside_an_image(tree)
        (svg,) = tree.find("svg")
        assert svg["role"] == "group"
        assert svg["aria-labelledby"] == "dl-1-t dl-1-d"
        assert {"dl-1-t", "dl-1-d"} <= tree.ids
        links = [a for a in tree.find("a") if a.get("href") == "/changes/7"]
        assert links == [
            {"href": "/changes/7", "aria-label": f"{SEVERITY_LABELS['high']}: 2 objects changed"}
        ]
        # the links take the focus, so the strip itself is no extra tab stop
        strips = [d for d in tree.find("div") if d.get("class") == "driftline__strip"]
        assert strips == [{"class": "driftline__strip"}]


def test_a_drift_line_without_change_links_stays_an_image() -> None:
    tree = parse(drift_line([{"kind": "ok", "age": 2.0}, {"kind": "failed", "age": 0.5}]))
    (svg,) = tree.find("svg")
    assert svg["role"] == "img"
    assert [a["href"] for a in tree.find("a")] == ["/sources/1"]  # the name, outside the drawing
    assert_no_link_inside_an_image(tree)


# ---- D2: scrollers without focusable content take the focus -----------------------------------


def test_a_drift_strip_without_links_is_a_focusable_named_group() -> None:
    cases: list[list[dict[str, Any]]] = [[], [{"kind": "ok", "age": float(n)} for n in range(31)]]
    for checks in cases:
        tree = parse(drift_line(checks, short=True))
        strips = [d for d in tree.find("div") if d.get("class") == "driftline__strip"]
        assert strips == [
            {
                "class": "driftline__strip",
                "tabindex": "0",
                "role": "group",
                "aria-labelledby": "dl-1-t",
            }
        ]
        assert "dl-1-t" in tree.ids


def trend() -> SimpleNamespace:
    bar = SimpleNamespace(severity="low", x=40, y=140, width=14, height=10)
    grid = [SimpleNamespace(y=100, label="2")]
    day = SimpleNamespace(label="24 Oct", total=1, low=1, medium=0, high=0, critical=0)
    return SimpleNamespace(grid=grid, bars=[bar], days=[day], description="1 item on 24 Oct.")


def test_the_posture_links_speak_in_words() -> None:
    # each posture link read as three fragments with no
    # words ("Critical needs a decision now 3"); the visible fragments are now hidden from
    # assistive technology and a full sentence names the link instead
    posture = SimpleNamespace(
        total=3,
        counts=[
            SimpleNamespace(
                severity="critical",
                label="Critical",
                count=3,
                share="needs a decision now",
                href="/changes?status=open&severity=critical",
            )
        ],
        segments=[],
        description="3 open changes.",
    )
    html = render_macro(
        '{% from "components/charts.html" import posture_ring %}'
        "{{ posture_ring(posture, 'posture') }}",
        posture=posture,
    )
    tree = parse(html)
    (link,) = [a for a in tree.find("a") if a.get("href", "").startswith("/changes")]
    assert link.get("aria-hidden") is None  # the link itself stays in the tree
    hidden = [s for s in tree.find("span") if s.get("class") == "visually-hidden"]
    assert hidden, html  # the sentence is there, as the link's accessible name
    assert 'aria-hidden="true"' in html and "3 open critical changes, needs a decision now" in html


def test_the_trend_chart_scroller_is_a_focusable_group_named_by_the_chart_title() -> None:
    tree = parse(
        render_macro(
            '{% from "components/charts.html" import trend_chart %}'
            '{{ trend_chart(trend, "trend") }}',
            trend=trend(),
        )
    )
    wraps = [d for d in tree.find("div") if d.get("class") == "chart-wrap"]
    assert wraps == [
        {"class": "chart-wrap", "tabindex": "0", "role": "group", "aria-labelledby": "trend-t"}
    ]
    assert "trend-t" in tree.ids
    (svg,) = [s for s in tree.find("svg") if s.get("class") == "chart"]
    assert svg["role"] == "img"


def test_the_trend_chart_y_axis_stays_outside_the_scroller() -> None:
    """The y-axis labels are their own drawing beside the scroller, so a scroll that
    opens on today cannot hide them; the scroller keeps its focus and name."""
    html = render_macro(
        '{% from "components/charts.html" import trend_chart %}{{ trend_chart(trend, "trend") }}',
        trend=trend(),
    )
    frame = html.index('<div class="chart-frame">')
    axis = html.index('<div class="chart-axis" aria-hidden="true">')
    wrap = html.index('<div class="chart-wrap"')
    assert frame < axis < wrap
    labels = html[axis:wrap]
    assert ">2</span>" in labels and ">0</span>" in labels and "<svg" not in labels
    plot = html[wrap : html.index("</svg>", wrap)]
    assert 'viewBox="30 0 570 154"' in plot
    assert "<text" not in plot  # no label is SVG text that shrinks with the drawing (F3)
    days = html.index('<div class="chart-days" aria-hidden="true">')
    assert wrap < days < html.index("</details>") and "30 days ago" in html[days:]
    tree = parse(html)
    (svg,) = [s for s in tree.find("svg") if s.get("class") == "chart"]
    assert svg["aria-labelledby"] == "trend-t trend-d"


def test_a_focused_scroller_shows_the_focus_ring() -> None:
    """The scrollers have no focus rule of their own; the one ring of app.css must reach them."""
    css = _strip_comments((STATIC / "app.css").read_text(encoding="utf-8"))
    ring = [body for head, body in _rules(css) if head.strip() == ":focus-visible"]
    assert ring and re.search(r"outline:\s*2px solid var\(--focus\)", ring[0])
    for selector in (".chart-wrap", ".driftline__strip"):
        for head, body in _rules(css):
            if selector in head and ":focus" in head:
                assert not re.search(r"outline:\s*(none|0)", body), head


# ---- D3: colour transitions only on hover -----------------------------------------------------


def _strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)


def _rules(css: str) -> list[tuple[str, str]]:
    """Every style rule as (selector list, body), the rules inside @media blocks included."""
    found: list[tuple[str, str]] = []
    depth, start, body, head = 0, 0, 0, ""
    for index, char in enumerate(css):
        if char == "{":
            if depth == 0:
                head, body = css[start:index].strip(), index + 1
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                inner = css[body:index]
                if head.startswith("@"):
                    found.extend(_rules(inner))
                else:
                    found.append((head, inner))
                start = index + 1
    return found


def _faded_properties(body: str) -> set[str]:
    names: set[str] = set()
    for value in re.findall(r"(?<![-\w])transition(?:-property)?\s*:\s*([^;]+)", body):
        for part in value.split(","):
            words = part.split()
            if words:
                names.add(words[0])
    return names


def colour_fades_at_rest() -> list[str]:
    found = []
    for sheet in SHEETS:
        css = _strip_comments((STATIC / sheet).read_text(encoding="utf-8"))
        for head, body in _rules(css):
            faded = _faded_properties(body) & COLOUR_PROPERTIES
            resting = [part.strip() for part in head.split(",") if ":hover" not in part]
            if faded and resting:
                found.append(f"{sheet}: {', '.join(resting)} fades {sorted(faded)}")
    return found


def test_no_resting_rule_fades_a_text_or_background_colour() -> None:
    assert colour_fades_at_rest() == []


def test_the_check_finds_a_resting_colour_fade() -> None:
    """The check above must be able to fail: a rule like the old .btn one is found."""
    old = ".btn { color: var(--text); transition: background var(--t-fast) var(--ease-out); }"
    [(_, body)] = _rules(old)
    assert _faded_properties(body) == {"background"}
    [(head, _)] = _rules(".btn:hover { transition: background 120ms; }")
    assert all(":hover" in part for part in head.split(","))


def test_the_hover_rules_keep_their_fade() -> None:
    """The look stays: the pointer's hover still fades in on the same controls."""
    wanted = {
        "app.css": (".btn:hover", ".chip:hover", ".nav__group a:hover"),
        "history.css": (".resource-rail a:hover",),
        "summary-head.css": (".tabs a:hover",),
    }
    for sheet, selectors in wanted.items():
        css = _strip_comments((STATIC / sheet).read_text(encoding="utf-8"))
        rules = {head.strip(): body for head, body in _rules(css)}
        for selector in selectors:
            assert re.search(r"var\(--t-fast\)", rules[selector]), (sheet, selector)
            assert _faded_properties(rules[selector]) & COLOUR_PROPERTIES, (sheet, selector)


# ---- the contrast round: muted items, danger hover, replay heat -------------------------------


def test_a_muted_item_is_marked_by_a_dashed_rule_not_by_fading() -> None:
    """A muted change item faded everything on the row to 0.72 opacity, which pulled its
    severity badge under the 4.5 to 1 text minimum; the row steps back with a dashed left
    rule in the colour of its muted tag instead, and the text keeps its full strength."""
    css = _strip_comments((STATIC / "app.css").read_text(encoding="utf-8"))
    rules = {head.strip(): body for head, body in _rules(css)}
    muted = rules[".item--muted"]
    assert "opacity" not in muted
    assert re.search(r"border-left:\s*1px dashed var\(--slate\)", muted)
    assert re.search(r"padding-left:\s*var\(--sp-3\)", muted)
    # the left rule is the muted marking of the row, so it matches the tag's dashed frame
    assert re.search(r"border:\s*1px dashed var\(--slate\)", rules[".item__muted"])


def test_the_danger_hover_keeps_the_wash_but_not_the_alert_text() -> None:
    """The alert red on the critical tint measured under the 4.5 to 1 text minimum in the
    light theme, so the danger hover takes the standard button text on the same tint."""
    css = _strip_comments((STATIC / "app.css").read_text(encoding="utf-8"))
    rules = {head.strip(): body for head, body in _rules(css)}
    hover = rules[".btn--danger:hover"]
    assert "var(--sev-critical-tint)" in hover  # the wash stays
    assert re.search(r"color:\s*var\(--text\)", hover)
    assert "var(--alert)" not in hover


def test_the_days_after_the_replay_cursor_hide_their_counts() -> None:
    """A count faded to a third of its ink cannot pass the 4.5 to 1 text minimum, so the
    days after the replay cursor show their dimmed cell but not their number; the count
    returns when the cursor reaches the day, and the tooltip and the numbers table keep it."""
    css = _strip_comments((STATIC / "replay.css").read_text(encoding="utf-8"))
    rules = {head.strip(): body for head, body in _rules(css)}
    assert rules[".replay-cell.is-after .heat-n"].strip() == "display: none;"
    assert "fill-opacity: 0.22" in rules[".replay-cell.is-after .heat"]  # the day stays


# ---- the forms round: limits, confirmations, wrapping and the type tiles ----------------------


def _rules_of(sheet: str) -> dict[str, str]:
    css = _strip_comments((STATIC / sheet).read_text(encoding="utf-8"))
    return {head.strip(): body for head, body in _rules(css)}


def test_a_long_word_wraps_in_the_details_heading_and_the_ledger() -> None:
    """A host name or MAC in the 32 px heading of a details page could not wrap and ran past
    the page, and the ledger's nowrap held its sub-line on one line, so the table scrolled
    sideways on a phone."""
    app = _rules_of("app.css")
    heading = app[".summary-head h1"]
    assert re.search(r"overflow-wrap:\s*anywhere;", heading)
    assert re.search(r"min-width:\s*0;", heading)
    history = _rules_of("history.css")
    assert "white-space" not in history[".ledger .ledger__mark"]  # the sub-line wraps
    assert re.search(r"white-space:\s*nowrap;", history[".ledger .ledger__word"])


def test_the_narrow_table_shows_the_severity_initial_in_place_of_the_clipped_word() -> None:
    """Below 480 px the word of a severity badge was clipped to nothing, leaving the shape
    and colour alone; the badge now carries the word's initial, which the narrow-cell rule
    shows while the word stays clipped for screen readers."""
    rules = _rules_of("app.css")
    assert "display: none" in rules[".sev__initial"]
    assert rules[".data-table .sev .sev__initial"].strip() == "display: inline;"
    assert "clip" in rules[".data-table .sev .sev__label"]


def test_the_type_choice_becomes_a_grid_of_tiles_below_the_desktop_width() -> None:
    """Fifteen links in one rounded pill wrapped onto rows with no rule between the rows
    and a stray left border at the start of each wrapped row; below 1024 px the same links
    are tiles that each carry their own frame."""
    css = _strip_comments((STATIC / "app.css").read_text(encoding="utf-8"))
    # the narrow rule comes after the pill's, so the last pair of each selector is the tile one
    tiles = [body for head, body in _rules(css) if head.strip() == ".type-switch"][-1]
    assert re.search(r"display:\s*grid;", tiles)
    assert re.search(r"grid-template-columns:\s*repeat\(auto-fill, minmax\(150px, 1fr\)\);", tiles)
    assert "border: 0" in tiles  # the pill's frame is gone
    tile = [
        body
        for head, body in _rules(css)
        if re.sub(r"\s+", " ", head.strip()) == ".type-switch a, .type-switch a + a"
    ][-1]
    assert re.search(r"border:\s*1px solid var\(--border\);", tile)
    assert re.search(r"border-radius:\s*var\(--radius-s\);", tile)


def test_the_one_click_destructive_actions_are_confirm_steps() -> None:
    """Removing the channel or revoking a token fired at once; both are two-step controls
    now: the summary looks like the danger button and only the panel's Confirm button
    posts."""
    rules = _rules_of("settings.css")
    summary = rules[".confirm-step > summary"]
    assert re.search(r"border:\s*1px solid var\(--alert\);", summary)
    assert re.search(r"color:\s*var\(--alert\);", summary)
    assert "cursor: pointer" in summary and "list-style: none" in summary
    hover = rules[".confirm-step > summary:hover"]
    # the wash and the text of the danger button's hover, which the tint keeps readable
    assert "var(--sev-critical-tint)" in hover and "var(--text)" in hover
    panel = rules[".confirm-step__panel"]
    assert "white-space: normal" in panel  # the action cell keeps its text on one line


def test_the_columns_the_narrow_screens_drop_leave_their_facts_under_the_row() -> None:
    """A tablet lost the coverage note and a token's expiry and last use, and a phone a
    source's last attempt and version, a mute's reason, the picker's newest reading and a
    reading's system version; the row-sub lines stand in for all of them. Each shows only in
    the band where its column is gone, and a token's scopes join the line only on the phone:
    their column still shows between 480 and 1023 px."""
    css = _strip_comments((STATIC / "app.css").read_text(encoding="utf-8"))
    pairs = _rules(css)

    def bodies(head: str) -> list[str]:
        return [body for h, body in pairs if re.sub(r"\s+", " ", h.strip()) == head]

    hidden = bodies(
        ".data-table .row-sub-m, .data-table .row-sub-s, .data-table .row-sub-m .row-sub-s"
    )
    assert "display: none" in hidden[0]
    # the stylesheet holds several blocks of each width: anchor on the one that drops the
    # columns, then read the rule the same band adds for standing in
    tablet = css.split("@media (max-width: 1023px) {\n  .table-wrap {\n", 1)[1]
    assert "display: block" in tablet.split(".data-table .row-sub-m {\n", 1)[1].split("}", 1)[0]
    phone = css.split("@media (max-width: 479px) {\n  .data-table .col-hide-s,\n", 1)[1]
    assert "display: block" in phone.split(".data-table .row-sub-s {\n", 1)[1].split("}", 1)[0]
    # the scopes join inline, not on a line of their own
    joined = phone.split(".data-table .row-sub-m .row-sub-s {\n", 1)[1].split("}", 1)[0]
    assert "display: inline" in joined


def test_a_phone_shows_the_order_of_the_change_list_and_the_account_name_stays_spoken() -> None:
    """Below 480 px the Detected heading, the only way to sort the change list by time, went
    with its column; the order links stand in there and nowhere wider. Below 768 px the
    account button's name and role were display none, so a screen reader heard only
    ", account menu"; they are now clipped, not removed."""
    css = _strip_comments((STATIC / "app.css").read_text(encoding="utf-8"))
    pairs = _rules(css)
    order = [body for head, body in pairs if head.strip() == ".sort-s"]
    assert "display: none" in order[0]
    assert "display: flex" in order[-1]
    phone = css.split("@media (max-width: 479px) {\n  .data-table .row-status-s {", 1)[1]
    assert ".sort-s {" in phone.split("@media", 1)[0]
    raw = (STATIC / "app.css").read_text(encoding="utf-8")
    account = raw.split("@media (max-width: 767px) {\n  .user-id {", 1)[1].split("}", 1)[0]
    assert "display: none" not in account
    assert "clip: rect(0 0 0 0)" in account and "position: absolute" in account
