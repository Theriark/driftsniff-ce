"""The browser journeys: a person using the real application.

The tests run in file order and share one signed-in tab, as one person's session does; a
failure early on makes the later journeys fail too, so read the first red one. The data is
the Development fixture (three synthetic changes of several severities) plus what the
journeys make themselves. Nothing leaves 127.0.0.1 and no real source or credential is
involved.

Every page and every refused state is audited with axe at 1440, 768 and 390 pixels in the
light and dark scheme (support.py); the screenshots land in E2E_ARTIFACT_DIR.
"""

import math
import re

import pytest
from playwright.sync_api import Browser, Locator, Page, Route, expect

from .server import LiveApp
from .support import Accounts, Audit, Watch

FIXTURE_SOURCE = "DEV-FIXTURE synthetic (removable)"
FAKE_SOURCE = "E2E fake source"
PUSH_FIELDS = "unifi-networks: id, name, vlanId"
READER_NAME = "e2e-reader"
STATE: dict[str, list[int]] = {}


def open_page(page: Page, app: LiveApp, path: str) -> None:
    page.goto(f"{app.base_url}{path}")
    expect(page.locator("main")).to_be_visible()


def sign_in(page: Page, app: LiveApp, user: str, password: str) -> None:
    open_page(page, app, "/login")
    page.fill("#username", user)
    page.fill("#password", password)
    page.get_by_role("button", name="Sign in").click()
    expect(page).to_have_url(f"{app.base_url}/")


def change_ids(page: Page) -> list[int]:
    hrefs = page.eval_on_selector_all(
        "a[href^='/changes/']", "els => els.map(e => e.getAttribute('href'))"
    )
    found = {int(m.group(1)) for m in map(re.compile(r"/changes/(\d+)$").search, hrefs) if m}
    return sorted(found)


def test_01_setup_creates_the_first_admin(
    page: Page, app: LiveApp, accounts: Accounts, audit: Audit, watch: Watch
) -> None:
    open_page(page, app, "/setup")
    expect(page.get_by_role("heading", name="Create the first admin")).to_be_visible()
    audit.current(page, "setup")
    # a wrong code is refused, the page stays and the password is never filled back in
    watch.allow_refusals = True
    page.fill("#code", "WRONG-WRONG-WRONG-0")
    page.fill("#username", accounts.admin)
    page.fill("#password", accounts.admin_password)
    page.get_by_role("button", name="Create admin and sign in").click()
    expect(page.get_by_role("heading", name="Create the first admin")).to_be_visible()
    expect(page.locator("#username")).to_have_value(accounts.admin)
    expect(page.locator("#password")).to_have_value("")
    audit.current(page, "setup-wrong-code")
    page.fill("#code", app.setup_code)
    page.fill("#password", accounts.admin_password)
    page.get_by_role("button", name="Create admin and sign in").click()
    expect(page).to_have_url(f"{app.base_url}/")
    expect(page.locator(".user-name")).to_have_text(accounts.admin)
    # setup is gone once an admin exists: a 404, which the browser logs as a console error
    response = page.goto(f"{app.base_url}/setup")
    assert response is not None and response.status == 404


def test_02_sign_out_and_sign_in(
    page: Page, app: LiveApp, accounts: Accounts, audit: Audit, watch: Watch
) -> None:
    open_page(page, app, "/")
    page.locator(".user-menu summary").click()
    page.get_by_role("button", name="Sign out").click()
    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
    expect(page.get_by_text("Signed out").first).to_be_visible()
    audit.current(page, "login")
    watch.allow_refusals = True
    page.fill("#username", accounts.admin)
    page.fill("#password", "not the password at all")
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
    expect(page.locator("#password")).to_have_value("")
    audit.current(page, "login-failed")
    watch.allow_refusals = False
    sign_in(page, app, accounts.admin, accounts.admin_password)
    expect(page.locator(".user-name")).to_have_text(accounts.admin)


def test_03_dashboard_and_the_change_list(page: Page, app: LiveApp, audit: Audit) -> None:
    open_page(page, app, "/")
    expect(page).to_have_title(re.compile("Dashboard"))
    audit.current(page, "dashboard")
    open_page(page, app, "/changes")
    ids = change_ids(page)
    assert len(ids) >= 3, f"the fixture makes three changes, the list links {ids}"
    STATE["changes"] = ids
    audit.current(page, "changes-list")
    page.fill("#q", "zzzz-nothing-matches-this")
    page.get_by_role("button", name="Apply").click()
    expect(page.get_by_text("No change matches these filters")).to_be_visible()
    audit.current(page, "changes-list-no-match")


def test_04_add_a_fake_push_source(page: Page, app: LiveApp, audit: Audit, watch: Watch) -> None:
    open_page(page, app, "/sources")
    expect(page.get_by_text(FIXTURE_SOURCE).first).to_be_visible()
    audit.current(page, "sources-list")
    open_page(page, app, "/sources/new?type=push")
    audit.current(page, "source-form")
    # an empty name is refused with the field marked
    watch.allow_refusals = True
    page.fill("#push_fields", PUSH_FIELDS)
    page.get_by_role("button", name="Add source").click()
    expect(page.get_by_text("Check the marked fields")).to_be_visible()
    audit.current(page, "source-form-refused")
    watch.allow_refusals = False
    page.fill("#name", FAKE_SOURCE)
    page.fill("#push_fields", PUSH_FIELDS)
    page.get_by_role("button", name="Add source").click()
    expect(page).to_have_url(re.compile(r"/sources/\d+(\?notice=created)?$"))
    expect(page.get_by_role("heading", name=FAKE_SOURCE, level=1)).to_be_visible()
    expect(page.get_by_text("Source added")).to_be_visible()
    audit.current(page, "source-detail")


def test_05_note_and_acknowledge_a_change(
    page: Page, app: LiveApp, audit: Audit, watch: Watch
) -> None:
    change = STATE["changes"][0]
    open_page(page, app, f"/changes/{change}")
    expect(page.get_by_role("heading", level=1)).to_be_visible()
    audit.current(page, "change-detail")
    # an empty note is refused, nothing is stored
    watch.allow_refusals = True
    page.get_by_role("button", name="Save note").click()
    expect(page.get_by_text("Write the note first.")).to_be_visible()
    audit.current(page, "change-detail-note-refused")
    watch.allow_refusals = False
    page.fill("#note", "e2e note: checked the VLAN with the site owner")
    page.get_by_role("button", name="Save note").click()
    expect(page.get_by_text("Note saved")).to_be_visible()
    expect(page.get_by_text("e2e note: checked the VLAN")).to_be_visible()
    page.fill("#ack-comment", "e2e acknowledgement: expected change")
    page.get_by_role("button", name="Acknowledge change").click()
    expect(page.get_by_text("Change acknowledged")).to_be_visible()
    expect(page.get_by_text("e2e acknowledgement: expected change")).to_be_visible()
    expect(page.get_by_role("button", name="Acknowledge again")).to_be_visible()
    audit.current(page, "change-detail-acknowledged")


def test_06_mute_and_unmute_a_path(page: Page, app: LiveApp, audit: Audit) -> None:
    for change in STATE["changes"]:
        open_page(page, app, f"/changes/{change}")
        if page.locator("summary", has_text="Mute this path").count():
            break
    else:
        pytest.fail("no change of the fixture offers a mutable path")
    page.locator("summary", has_text="Mute this path").first.click()
    page.locator("input[name=reason]").first.fill("e2e mute: noisy field")
    audit.current(page, "change-detail-mute-open")
    page.get_by_role("button", name="Mute path").first.click()
    expect(page.get_by_text("Path muted").first).to_be_visible()
    open_page(page, app, "/changes")
    expect(page.get_by_role("heading", name=re.compile("Muted paths"))).to_be_visible()
    page.locator("summary", has_text="Muted paths").click()
    # the reason is in the Reason column and in the sub line under the resource, which a
    # phone reads instead of the dropped column; both are in the row
    expect(page.get_by_text("e2e mute: noisy field")).to_have_count(2)
    audit.current(page, "changes-list-with-mute")
    page.get_by_role("button", name="Unmute").click()
    expect(page.get_by_text("Mute removed")).to_be_visible()
    expect(page.get_by_role("heading", name=re.compile("Muted paths"))).to_have_count(0)


def test_07_history_and_current_configuration(page: Page, app: LiveApp, audit: Audit) -> None:
    open_page(page, app, "/history")
    audit.current(page, "history-sources")
    page.get_by_role("link", name=re.compile("DEV-FIXTURE")).first.click()
    expect(page).to_have_url(re.compile(r"/history/\d+$"))
    expect(page).to_have_title(re.compile("History of DEV-FIXTURE"))
    audit.current(page, "history-snapshots")
    open_page(page, app, "/configuration")
    audit.current(page, "configuration-sources")
    page.get_by_role("link", name=re.compile("DEV-FIXTURE")).first.click()
    expect(page).to_have_url(re.compile(r"/configuration/\d+$"))
    expect(page).to_have_title(re.compile("Configuration of DEV-FIXTURE"))
    expect(page.get_by_text(re.compile("FIXTURE")).first).to_be_visible()
    audit.current(page, "configuration-current")


def test_08_create_and_revoke_an_api_token(page: Page, app: LiveApp, audit: Audit) -> None:
    open_page(page, app, "/settings")
    audit.current(page, "settings")
    page.fill("#token-name", READER_NAME)
    page.get_by_role("button", name="Make token").click()
    expect(page.get_by_role("heading", name=f"New token {READER_NAME}, shown once")).to_be_visible()
    expect(page.locator("#new-token")).not_to_have_value("")
    audit.current(page, "settings-token-created")
    # shown once: a fresh visit lists the token by its prefix, never the value
    open_page(page, app, "/settings")
    expect(page.locator("#new-token")).to_have_count(0)
    row = page.locator("tr", has_text=READER_NAME)
    # the state is in its column and in the line under the name a phone reads instead of the
    # dropped column; at this width the column shows
    expect(row.locator("td").get_by_text("Active")).to_be_visible()
    # revoking asks first: the step opens, names the token, and only Confirm posts
    page.get_by_text(f"Revoke {READER_NAME}", exact=True).click()
    expect(row.get_by_text(f"Revoke {READER_NAME}?")).to_be_visible()
    expect(row.get_by_text("Scripts using it stop at once.")).to_be_visible()
    row.get_by_role("button", name="Confirm revoke").click()
    row = page.locator("tr", has_text=READER_NAME)
    expect(row.locator("td").get_by_text("Revoked")).to_be_visible()
    expect(page.get_by_text(f"Revoke {READER_NAME}", exact=True)).to_have_count(0)
    audit.current(page, "settings-token-revoked")


def test_09_a_viewer_reads_and_never_changes(
    page: Page, browser: Browser, app: LiveApp, accounts: Accounts, audit: Audit
) -> None:
    open_page(page, app, "/settings")
    page.fill("#user-username", accounts.viewer)
    page.fill("#user-password", accounts.viewer_password)
    page.select_option("#user-role", "viewer")
    page.get_by_role("button", name="Add user").click()
    expect(page.get_by_text(accounts.viewer).first).to_be_visible()
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    try:
        viewer = context.new_page()
        viewer_watch = Watch()
        viewer_watch.attach(viewer)
        sign_in(viewer, app, accounts.viewer, accounts.viewer_password)
        open_page(viewer, app, f"/changes/{STATE['changes'][0]}")
        expect(viewer.get_by_role("button", name="Acknowledge again")).to_have_count(0)
        expect(viewer.get_by_role("button", name="Save note")).to_have_count(0)
        expect(viewer.get_by_role("button", name="Mute path")).to_have_count(0)
        expect(
            viewer.get_by_text("Your role can view changes but not acknowledge them.")
        ).to_be_visible()
        audit.current(viewer, "change-detail-viewer")
        response = viewer.goto(f"{app.base_url}/settings")
        assert response is not None and response.status == 403
        audit.current(viewer, "settings-not-allowed")
        unexpected = [e for e in viewer_watch.drain() if "status of 403" not in e]
        assert not unexpected, "\n".join(unexpected)
    finally:
        context.close()


def test_10_the_pages_work_without_javascript(
    browser: Browser, app: LiveApp, accounts: Accounts
) -> None:
    context = browser.new_context(viewport={"width": 390, "height": 844}, java_script_enabled=False)
    try:
        plain = context.new_page()
        sign_in(plain, app, accounts.admin, accounts.admin_password)
        open_page(plain, app, "/changes")
        assert change_ids(plain) == STATE["changes"]
        # the folded navigation opens with a details toggle, no script involved
        plain.locator(".menu-toggle summary").click()
        expect(plain.get_by_role("link", name="Changes").first).to_be_visible()
        open_page(plain, app, f"/changes/{STATE['changes'][0]}")
        plain.fill("#note", "e2e note without JavaScript")
        plain.get_by_role("button", name="Save note").click()
        expect(plain.get_by_text("Note saved")).to_be_visible()
        expect(plain.get_by_text("e2e note without JavaScript")).to_be_visible()
    finally:
        context.close()


REPLAY_CELL = re.compile(r'<a class="replay-cell[^"]*"[^>]*>.*?</a>', re.S)
# WebGL 2 in a headless Chromium comes from the software renderer, which it no longer picks alone
WEBGL_ARGS = ["--use-angle=swiftshader", "--enable-unsafe-swiftshader"]


def keep_first_replay_cell(html: str) -> str:
    """The source page with one heat-map cell left: its day has exactly one changed type."""
    kept: list[str] = []

    def one(match: re.Match[str]) -> str:
        if kept:
            return ""
        kept.append(match.group(0))
        return match.group(0)

    return REPLAY_CELL.sub(one, html)


# the scripts the replay journey runs in the page: the day of the one cell, the cursor moved to
# it (as replay.js moves it), the day the scene shows, and one drawn frame with the scene's facts
DAY_OF_CELL = "c => Number(c.getAttribute('data-day-index'))"
MOVE_CURSOR = (
    "(day) => { const s = document.querySelector('[data-replay]');"
    " s.querySelector('[data-replay-cursor]')"
    ".setAttribute('x', String(day * Number(s.getAttribute('data-pitch')))); }"
)
SHOWN_DAY = "(day) => document.querySelector('#replay-scene').scene.info().day === day"
DRAW_AND_READ = (
    "() => { const scene = document.querySelector('#replay-scene').scene;"
    " scene.draw(); return scene.info(); }"
)


def test_11_the_3d_replay_draws_a_day_with_one_changed_resource_type(
    browser: Browser, app: LiveApp, accounts: Accounts
) -> None:
    gl = browser.browser_type.launch(args=WEBGL_ARGS)
    try:
        context = gl.new_context(viewport={"width": 1440, "height": 900})
        tab = context.new_page()
        gl_watch = Watch()
        gl_watch.attach(tab)
        sign_in(tab, app, accounts.admin, accounts.admin_password)
        open_page(tab, app, "/sources")
        href = tab.get_by_role("link", name=FIXTURE_SOURCE).first.get_attribute("href")
        assert href is not None and re.fullmatch(r"/sources/\d+", href), href

        def one_cell(route: Route) -> None:
            response = route.fetch()
            route.fulfill(response=response, body=keep_first_replay_cell(response.text()))

        context.route(f"{app.base_url}{href}", one_cell)
        open_page(tab, app, href)
        scene = tab.locator("#replay-scene")
        expect(scene).to_have_attribute("data-scene-state", "ready", timeout=30_000)
        scene.scroll_into_view_if_needed()
        day = tab.eval_on_selector(".replay-cell", DAY_OF_CELL)
        tab.evaluate(MOVE_CURSOR, day)
        tab.wait_for_function(SHOWN_DAY, arg=day)
        info = tab.evaluate(DRAW_AND_READ)
        assert info["cells"] == 1 and info["cards"] == 1, info
        # the lone card rests at a real height: it was NaN (0 / 0), so the card was not drawn and
        # three.js logged "Computed radius is NaN"
        assert all(math.isfinite(height) for height in info["heights"]), info
        # the software renderer may log driver notes; a NaN or an uncaught error is the bug
        errors = [e for e in gl_watch.drain() if "NaN" in e or e.startswith("page error")]
        assert not errors, "\n".join(errors)
    finally:
        gl.close()


# Records, across page loads of one tab, whether each page was handed a cross-document view
# transition, and every unhandled promise rejection. With e2e-force-skip set it skips each
# transition a page is handed, as the browser does when it aborts one: the page's own handler
# must still take the rejection.
TRANSITION_RECORDER = """
(() => {
  // a document without storage (a blank page before the first load) records nothing
  try { sessionStorage.length; } catch (error) { return; }
  const read = (key) => JSON.parse(sessionStorage.getItem(key) || "[]");
  const push = (key, value) => sessionStorage.setItem(key, JSON.stringify([...read(key), value]));
  addEventListener("pagereveal", (event) => {
    const transition = event.viewTransition;
    const skip = Boolean(transition) && sessionStorage.getItem("e2e-force-skip") === "1";
    if (skip) transition.skipTransition();
    const path = location.pathname + location.search;
    push("e2e-reveals", {path: path, transition: Boolean(transition), skipped: skip});
  });
  addEventListener("unhandledrejection", (event) => {
    push("e2e-rejections", String((event.reason && event.reason.message) || event.reason));
  });
})();
"""
READ_REVEAL = "() => JSON.parse(sessionStorage.getItem('e2e-reveals') || '[]').at(-1)"
REVEALED = (
    "(path) => (JSON.parse(sessionStorage.getItem('e2e-reveals') || '[]').at(-1) || {}).path"
    " === path"
)


def revealed(tab: Page, path: str) -> dict[str, object]:
    """The record of the page at path, once it has been revealed (its URL can change first)."""
    tab.wait_for_function(REVEALED, arg=path)
    record: dict[str, object] = tab.evaluate(READ_REVEAL)
    return record


READ_REJECTIONS = "() => JSON.parse(sessionStorage.getItem('e2e-rejections') || '[]')"
ABORTED_TRANSITION = (
    "() => { Promise.reject(new DOMException('Transition was aborted because of invalid state."
    " Page already revealed', 'InvalidStateError')); }"
)


def test_12_a_form_post_leaves_a_clean_console_and_no_page_transition(
    browser: Browser, app: LiveApp, accounts: Accounts
) -> None:
    """After a form post and its redirect the browser could abort the cross-fade and reject a
    transition the page had never been handed: "Uncaught (in promise) InvalidStateError:
    Transition was aborted because of invalid state. Page already revealed". A page change
    after a POST now has no transition; a link keeps it, and a skipped one stays quiet."""
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    context.add_init_script(TRANSITION_RECORDER)
    try:
        tab = context.new_page()
        tab_watch = Watch()
        tab_watch.attach(tab)
        sign_in(tab, app, accounts.admin, accounts.admin_password)  # POST /login, then /
        assert revealed(tab, "/") == {"path": "/", "transition": False, "skipped": False}
        open_page(tab, app, "/account")
        tab.get_by_role("textbox", name="Display name").fill("Journey Admin")
        tab.get_by_role("button", name="Save name").click()  # POST /account/name
        expect(tab).to_have_url(f"{app.base_url}/account?done=name")
        assert revealed(tab, "/account?done=name")["transition"] is False
        # a link still cross-fades: the opt-out is for the page after a post only
        tab.get_by_role("link", name="Changes").first.click()
        expect(tab).to_have_url(f"{app.base_url}/changes")
        assert revealed(tab, "/changes") == {
            "path": "/changes",
            "transition": True,
            "skipped": False,
        }
        # a transition the browser gives up rejects its promises; the page takes them
        tab.evaluate("() => sessionStorage.setItem('e2e-force-skip', '1')")
        tab.get_by_role("link", name="Sources").first.click()
        expect(tab).to_have_url(f"{app.base_url}/sources")
        assert revealed(tab, "/sources") == {
            "path": "/sources",
            "transition": True,
            "skipped": True,
        }
        # and a post with the forced skip on is handed nothing to give up
        tab.locator(".user-menu summary").click()
        tab.get_by_role("button", name="Sign out").click()  # POST /logout
        expect(tab).to_have_url(f"{app.base_url}/login?signed-out=1")
        assert revealed(tab, "/login?signed-out=1")["transition"] is False
        tab.wait_for_timeout(500)
        assert tab.evaluate(READ_REJECTIONS) == []
        errors = tab_watch.drain()
        assert not errors, "\n".join(errors)
        # the race a test cannot time: the browser aborts a transition after pagereveal, which
        # no page is handed; its rejection is taken by name, any other one still shows
        tab.evaluate(ABORTED_TRANSITION)
        tab.wait_for_timeout(300)
        assert tab_watch.drain() == []
        tab.evaluate("() => { Promise.reject(new Error('e2e control rejection')); }")
        tab.wait_for_timeout(300)
        assert any("e2e control rejection" in error for error in tab_watch.drain())
    finally:
        context.close()


def escape_closes(tab: Page, summary: Locator, *, tab_inside: bool) -> None:
    """Open the panel of a summary with Enter, optionally move into it with Tab, then press
    Escape: the panel closes and the focus is back on its summary."""
    panel = summary.locator("xpath=..")
    summary.focus()
    tab.keyboard.press("Enter")
    expect(panel).to_have_attribute("open", "")
    if tab_inside:
        tab.keyboard.press("Tab")
        assert tab.evaluate(
            "(panel) => panel.contains(document.activeElement)", panel.element_handle()
        )
    tab.keyboard.press("Escape")
    expect(panel).not_to_have_attribute("open", "")
    expect(summary).to_be_focused()


def test_13_escape_closes_the_open_panel_and_returns_the_focus(
    page: Page, browser: Browser, app: LiveApp, accounts: Accounts
) -> None:
    """Escape closed the shell's menus and the Filters panel only; a Revoke confirmation, Mute
    this path, a rule's reason, the number tables and the replay keys stayed open. Every open
    details panel that holds the focus now closes on Escape, the focus back on its summary."""
    open_page(page, app, "/settings")
    page.fill("#token-name", "e2e-escape")
    page.get_by_role("button", name="Make token").click()
    expect(page.get_by_role("heading", name="New token e2e-escape, shown once")).to_be_visible()
    open_page(page, app, "/settings")
    escape_closes(page, page.locator("summary", has_text="Revoke e2e-escape"), tab_inside=True)
    open_page(page, app, f"/changes/{STATE['changes'][0]}")
    escape_closes(
        page, page.locator("summary", has_text="Why is this rated").first, tab_inside=False
    )
    mute = page.locator("summary", has_text="Mute this path")
    if mute.count():
        escape_closes(page, mute.first, tab_inside=True)
    open_page(page, app, "/")
    escape_closes(
        page,
        page.locator("summary", has_text="Show the numbers as a table").first,
        tab_inside=False,
    )
    open_page(page, app, "/sources")
    href = page.get_by_role("link", name=FIXTURE_SOURCE).first.get_attribute("href")
    open_page(page, app, str(href))
    escape_closes(page, page.locator("summary", has_text="Keys of the replay"), tab_inside=False)

    # the phone navigation is the sibling of its toggle: Escape on one of its links closed it
    # and dropped the focus to the page; it goes back to Navigation
    phone = browser.new_context(viewport={"width": 390, "height": 844})
    try:
        tab = phone.new_page()
        sign_in(tab, app, accounts.admin, accounts.admin_password)
        open_page(tab, app, "/changes")
        toggle = tab.locator(".menu-toggle summary")
        toggle.click()
        expect(tab.locator(".menu-toggle")).to_have_attribute("open", "")
        tab.keyboard.press("Tab")
        assert tab.evaluate("() => document.activeElement.closest('.nav') !== null")
        tab.keyboard.press("Escape")
        expect(tab.locator(".menu-toggle")).not_to_have_attribute("open", "")
        expect(toggle).to_be_focused()
    finally:
        phone.close()


def test_99_the_server_log_has_no_traceback(app: LiveApp) -> None:
    assert app.process.poll() is None, "the application stopped during the journeys"
    assert "Traceback" not in app.log_text(), app.log_text()[-2000:]
