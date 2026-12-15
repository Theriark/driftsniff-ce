"""The settings page through the real application (the page layer, frontend).

The service tests (``test_settings_routes.py``, ``test_settings_canaries.py``) ask the routes
for JSON. These ask them the way a browser does, with ``Accept: text/html`` and plain form posts
that carry the CSRF value as a field, and check what a person sees. The checks of the
settings page, each with its tests here:

1. the page is the admin's; operator and viewer get the not-allowed page, nobody is sent to sign
   in, and no link on the page answers 404: ``test_an_admin_gets_the_page_with_its_five_parts``,
   ``test_an_operator_and_a_viewer_get_the_not_allowed_page``,
   ``test_a_browser_without_a_session_is_sent_to_sign_in``, ``test_no_link_of_the_page_is_a_404``;
2. a token is shown once, the list shows its prefix only, revoke works and no value or hash is
   on the page afterwards: ``test_a_new_token_is_shown_once_and_then_only_its_prefix``,
   ``test_revoking_a_token_comes_back_with_a_notice``;
3. the channel never shows its path, query or password, a blocked address is refused with the
   field marked, every write is audited:
   ``test_a_saved_webhook_shows_its_host_only_and_never_the_path_or_query``,
   ``test_a_blocked_address_is_refused_with_the_field_marked_and_not_filled_back``,
   ``test_an_smtp_password_is_never_filled_back_or_shown``,
   ``test_test_message_signing_key_and_removal_are_audited``;
4. retention 29, 366 and text are refused with the field marked and nothing stored; 30 and 365
   are kept: ``test_retention_outside_its_rule_is_refused_with_the_field_marked``,
   ``test_retention_30_and_365_are_saved``, ``test_the_storage_warning_follows_its_rule_too``;
5. users are added, disabled and enabled; a disabled user's sessions end; a user's own page
   changes the role and deletes the user with the typed name:
   ``test_an_admin_adds_disables_and_enables_a_user_from_the_page``,
   ``test_a_taken_name_is_refused_with_the_name_marked``,
   ``test_a_role_is_changed_and_a_user_deleted_from_the_page``;
6. every write needs the CSRF value, hostile names are escaped, the page has no inline style or
   script: ``test_every_form_of_the_page_posts_the_csrf_value_and_fails_without_it``,
   ``test_a_hostile_user_name_is_escaped``, ``test_the_page_has_no_inline_style_or_script``;
7. the browser check at 1440, 768 and 390 in both themes is made by hand, not a test; the
   stylesheet the page loads is checked in ``test_the_page_loads_its_stylesheet_after_the_shell``.

Carry-overs of the PR 107 verdicts: the last-admin guard through the HTTP
route (``test_the_last_enabled_admin_cannot_be_disabled_through_the_route`` and
``test_an_admin_cannot_disable_their_own_account_from_the_page``; the role and delete routes
bring their own,
``test_the_last_enabled_admin_keeps_the_role_and_the_account_through_the_routes``) and the
generic text for an unknown field
(``test_an_unknown_field_is_refused_without_repeating_its_name``). Carry-overs of the PR 108
review (notes): number fields carry the server's bounds, a refused channel
does not fill the SMTP login back in, and a show-once answer turns a reload into the plain page.
Carry-overs of the forms round: the text inputs state the limits the server enforces, the role
help lists every role itself instead of following the rendered selection, and removing the
channel or a token confirms before it fires
(``test_the_text_inputs_state_the_limits_the_server_enforces``,
``test_the_role_help_lists_every_role_itself``,
``test_removing_the_channel_confirms_before_it_stops_every_alert``,
``test_revoking_a_token_confirms_before_it_stops_the_scripts``).
Everything is synthetic; text that must never be shown starts with CANARY-.
"""

import re
from html.parser import HTMLParser
from typing import Any

import pytest
import sqlalchemy as sa
from httpx import Response

from driftsniff.db.tables import audit_events, path_mutes, settings, users
from driftsniff.sources.retention import MAX_RETENTION_DAYS, MIN_RETENTION_DAYS
from driftsniff.web.bearer import MAX_EXPIRY_DAYS, hash_token
from driftsniff.web.settings_page import UNKNOWN_FIELD_TEXT
from driftsniff.web.settings_store import MAX_STORAGE_WARNING_GB, MIN_STORAGE_WARNING_GB
from driftsniff.web.templating import static_url

from .appkit import CORRECT, Kit, Session

BROWSER = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
NEW_PASSWORD = "CANARY-a new user password"  # noqa: S105
SMTP_PASSWORD = "CANARY-smtp-password"  # noqa: S105
SHORT_PASSWORD = "x"  # noqa: S105
HOSTILE = "<script>alert('CANARY-xss')</script>"
SECTIONS = ("users", "tokens", "notifications", "retention", "about")


class Tags(HTMLParser):
    """The start tags of a page with their attributes, and its text."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.words: list[str] = []
        self.feed(text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data: str) -> None:
        self.words.append(data)

    def attrs(self, name: str) -> list[dict[str, str | None]]:
        return [attrs for tag, attrs in self.tags if tag == name]

    def by_id(self, element_id: str) -> dict[str, str | None]:
        found = [attrs for _tag, attrs in self.tags if attrs.get("id") == element_id]
        assert len(found) == 1, element_id
        return found[0]

    def text(self) -> str:
        return " ".join(" ".join(self.words).split())


def browser(session: Session) -> dict[str, str]:
    """The headers of a browser of the session: the cookie and the origin, the CSRF value is
    a field of each form, like the page sends it."""
    return {**session.headers(csrf=False), **BROWSER}


def show(kit: Kit, session: Session) -> Response:
    return kit.client.get("/settings", headers=browser(session))


def submit(kit: Kit, session: Session, path: str, fields: dict[str, Any]) -> Response:
    """A form of the page posted by the browser, with the CSRF value as its field."""
    data = {"csrf_token": session.csrf, **fields}
    return kit.client.post(path, headers=browser(session), data=data)


def html(response: Response, status: int = 200) -> Tags:
    assert response.status_code == status, response.text[:600]
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    return Tags(response.text)


def saved(response: Response, notice: str, section: str) -> None:
    assert response.status_code == 303, response.text[:600]
    assert response.headers["location"] == f"/settings?notice={notice}#{section}"


def stored(kit: Kit) -> dict[str, str]:
    with kit.store.read() as connection:
        rows = connection.execute(sa.select(settings.c.key, settings.c.value))
        return {str(row.key): str(row.value) for row in rows}


def actions(kit: Kit) -> list[str]:
    with kit.store.read() as connection:
        rows = connection.execute(sa.select(audit_events.c.action).order_by(audit_events.c.id))
        return [str(row.action) for row in rows]


def disabled_users(kit: Kit) -> list[str]:
    with kit.store.read() as connection:
        rows = connection.execute(sa.select(users.c.username).where(users.c.disabled.is_(True)))
        return sorted(str(row.username) for row in rows)


def marked(page: Tags, field_id: str) -> None:
    """The field is marked invalid and points at its message."""
    attrs = page.by_id(field_id)
    assert attrs.get("aria-invalid") == "true", field_id
    assert f"{field_id}-error" in str(attrs.get("aria-describedby")), field_id


# ---- 1. who gets the page ---------------------------------------------------------------------


def test_the_last_clean_up_reads_in_the_products_words(kit: Kit) -> None:
    """The About card counted "snapshots thinned, states removed", the storage internals;
    the clean-up now speaks of old readings and stored values, the words the rest of the
    interface uses."""
    with kit.store.write() as connection:
        connection.execute(
            sa.insert(audit_events).values(
                at="2026-10-23T11:00:00Z",
                actor="system",
                action="retention.run",
                target=None,
                detail={
                    "retention_days": 30,
                    "events_deleted": 12,
                    "snapshots_thinned": 3,
                    "states_removed": 5,
                    "freed_bytes": 4096,
                },
            )
        )
    text = html(show(kit, kit.new_session("admin"))).text()
    assert "kept 30 days: 12 changes removed, 3 old readings thinned" in text
    assert "5 stored values removed" in text
    assert "snapshots thinned" not in text and "states removed" not in text


def test_an_admin_gets_the_page_with_its_five_parts(kit: Kit) -> None:
    response = show(kit, kit.new_session("admin"))
    page = html(response)
    for section in SECTIONS:
        assert page.by_id(section)
    links = [str(attrs.get("href")) for attrs in page.attrs("a")]
    jumps = [link for link in links if link.startswith("#") and link != "#main"]  # skip link
    assert jumps == [f"#{name}" for name in SECTIONS]
    assert "<h1>Settings</h1>" in response.text
    text = page.text()
    for words in ("Add a user", "Make a token", "Set a channel", "Save retention", "Save warning"):
        assert words in text, words
    # the three users of the kit, the admin's own row marked and without a disable form
    actions_of_forms = {attrs.get("action") for attrs in page.attrs("form")}
    assert f"/settings/users/{kit.user_ids['viewer']}/disable" in actions_of_forms
    assert f"/settings/users/{kit.user_ids['admin']}/disable" not in actions_of_forms
    assert "You" in text and "Signed in" in text


def test_the_role_help_lists_every_role_itself(kit: Kit) -> None:
    """The help under the role select printed the words of whichever role the server had
    chosen at render time, so picking Admin went on describing Viewer, and "reads every
    page" was untrue of Settings besides; the help now says all three roles once."""
    admin = kit.new_session("admin")
    text = html(show(kit, admin)).text()
    assert "Viewer: sees changes, sources and history." in text
    assert "Operator: also runs checks and acknowledges changes." in text
    assert "Admin: also changes sources, users and settings." in text


def test_the_text_inputs_state_the_limits_the_server_enforces(kit: Kit) -> None:
    """No text input stated its limit, so a too-long value was refused only after the round
    trip; the fields now carry the numbers the server checks against."""
    page = html(show(kit, kit.new_session("admin")))
    by_id = {attrs.get("id"): attrs for attrs in page.attrs("input")}
    assert by_id["user-username"]["maxlength"] == "64"  # the user name rule, 3 to 64 characters
    assert by_id["user-password"]["maxlength"] == "256"
    assert by_id["token-name"]["maxlength"] == "80"


def test_revoking_a_token_confirms_before_it_stops_the_scripts(kit: Kit) -> None:
    """The revoke button of a token fired at once; the step now names the token, says what
    stops, and only its Confirm button posts."""
    admin = kit.new_session("admin")
    token_id = next(info.token_id for info in kit.tokens.list_tokens() if info.name == "read")
    raw = show(kit, admin).text
    step = re.search(
        rf'<details class="confirm-step confirm-step--small">'
        rf".*?/tokens/{token_id}/revoke.*?</details>",
        raw,
        re.S,
    )
    assert step is not None
    assert "<summary>Revoke" in step.group(0)
    assert "Scripts using it stop at once." in step.group(0)
    assert "Confirm revoke" in step.group(0)
    # the one-click form is gone: the action only exists inside the step
    assert raw.count(f'action="/tokens/{token_id}/revoke"') == 1


def test_removing_the_channel_confirms_before_it_stops_every_alert(kit: Kit) -> None:
    """Removing the only channel stopped every alert with one click; the step now says so
    and only its Confirm button posts."""
    admin = kit.new_session("admin")
    saved(
        submit(
            kit,
            admin,
            "/notifications/channel",
            {
                "type": "webhook",
                "url": "https://hooks.example/x",
                "min_severity": "high",
                "enabled": ["true", "false"],
            },
        ),
        "channel-saved",
        "notifications",
    )
    raw = show(kit, admin).text
    step = re.search(
        r'<details class="confirm-step">.*?/notifications/channel/remove.*?</details>', raw, re.S
    )
    assert step is not None
    assert "<summary>Remove channel" in step.group(0)
    assert "No alert leaves driftsniff again until a new one is set." in step.group(0)
    assert "Confirm remove" in step.group(0)
    assert raw.count('action="/notifications/channel/remove"') == 1


@pytest.mark.parametrize("role", ["operator", "viewer"])
def test_an_operator_and_a_viewer_get_the_not_allowed_page(kit: Kit, role: str) -> None:
    session = kit.new_session(role)
    page = html(show(kit, session), 403)
    assert "Your role does not allow this" in page.text()
    # the shell's own forms only: sign out and the change search of the top bar
    assert {attrs.get("action") for attrs in page.attrs("form")} <= {"/logout", "/changes"}
    for path, fields in (
        ("/settings/retention", {"retention_days": "90"}),
        ("/settings/users", {"username": "ada", "password": NEW_PASSWORD, "role": "admin"}),
        ("/tokens", {"name": "x", "scopes": "read"}),
        ("/notifications/channel", {"type": "webhook", "url": "https://hooks.example/a"}),
    ):
        assert submit(kit, session, path, fields).status_code == 403, path
    assert "retention_days" not in stored(kit)


def test_a_browser_without_a_session_is_sent_to_sign_in(kit: Kit) -> None:
    response = kit.client.get("/settings", headers=BROWSER)
    assert response.status_code == 303
    assert response.headers["location"] == "/login?next=/settings"


def test_no_link_of_the_page_is_a_404(kit: Kit) -> None:
    admin = kit.new_session("admin")
    page = html(show(kit, admin))
    links = {str(attrs.get("href")) for attrs in page.attrs("a")}
    paths = {link.split("#", 1)[0] for link in links if link.startswith("/")}
    assert paths, "the page links to the rest of the interface"
    for path in sorted(paths):
        answer = kit.client.get(path, headers=browser(admin))
        assert answer.status_code != 404, path


# ---- 2. API tokens ----------------------------------------------------------------------------


def test_a_new_token_is_shown_once_and_then_only_its_prefix(kit: Kit) -> None:
    admin = kit.new_session("admin")
    made = submit(kit, admin, "/tokens", {"name": "backup-report", "scopes": ["read", "enrich"]})
    page = html(made, 201)
    value = str(page.by_id("new-token").get("value"))
    assert value and "readonly" in page.by_id("new-token")
    assert "shown once" in page.text()
    listed = [info for info in kit.tokens.list_tokens() if info.name == "backup-report"]
    assert len(listed) == 1
    assert set(listed[0].scopes) == {"read", "enrich"}
    again = show(kit, admin).text
    assert value not in again
    assert hash_token(value) not in again and hash_token(value) not in made.text
    assert listed[0].prefix in again


def test_a_refused_token_marks_its_field(kit: Kit) -> None:
    admin = kit.new_session("admin")
    page = html(submit(kit, admin, "/tokens", {"name": "", "scopes": "read"}), 422)
    marked(page, "token-name")
    assert "The token was not made" in page.text()
    page = html(submit(kit, admin, "/tokens", {"name": "no-scope"}), 422)
    assert "The scopes must be one or both of: read, enrich." in page.text()
    assert page.by_id("token-scopes-error")


def test_revoking_a_token_comes_back_with_a_notice(kit: Kit) -> None:
    admin = kit.new_session("admin")
    token_id = next(info.token_id for info in kit.tokens.list_tokens() if info.name == "read")
    saved(submit(kit, admin, f"/tokens/{token_id}/revoke", {}), "token-revoked", "tokens")
    page = html(kit.client.get("/settings?notice=token-revoked", headers=browser(admin)))
    assert "Token revoked" in page.text()
    assert f"/tokens/{token_id}/revoke" not in {a.get("action") for a in page.attrs("form")}
    assert "token.revoked" in actions(kit)


def test_the_tokens_tab_counts_the_tokens_its_table_lists(kit: Kit) -> None:
    """The tab said API tokens 0 above a table of two revoked tokens."""
    admin = kit.new_session("admin")
    for info in kit.tokens.list_tokens():
        submit(kit, admin, f"/tokens/{info.token_id}/revoke", {})
    body = show(kit, admin).text
    listed = body.count('<code class="settings-sub">')
    assert listed >= 1
    tab = re.search(
        r'href="#tokens">API tokens<span class="tabs__count num">.*?</span>([0-9,]+)<', body
    )
    assert tab is not None and int(tab.group(1).replace(",", "")) == listed


def test_a_tokens_scopes_and_life_stand_under_its_name(kit: Kit) -> None:
    """Below the desktop width a token's Last used and Expires columns are gone, and below
    480 px the Scopes with them; the sub line under the token name keeps all three."""
    text = html(show(kit, kit.new_session("admin"))).text()
    assert "Read, Enrich · does not expire · last used never" in text
    assert "Read · does not expire · last used never" in text
    assert "Enrich · does not expire · last used never" in text


def test_a_tokens_state_stands_under_its_name_on_a_phone(kit: Kit) -> None:
    """With the State column on a 390 px screen an open Revoke panel widened the action
    column past the edge of the table, cutting off Confirm revoke; below 480 px the state
    goes under the token name and its column drops, so the panel fits beside the name."""
    raw = show(kit, kit.new_session("admin")).text
    table = raw.split("API tokens, only the start of each value", 1)[1].split("</table>", 1)[0]
    assert '<th scope="col" class="col-hide-s">State</th>' in table
    name = table.split('<th scope="row" class="settings-name">', 1)[1].split("</th>", 1)[0]
    state = name.split('<span class="row-status-s">', 1)[1]
    assert "Active" in state
    cells = table.split("</th>", 2)[2]
    assert '<td class="col-hide-s"><span class="status status--ok">' in cells


# ---- 3. the notification channel --------------------------------------------------------------


def test_a_saved_webhook_shows_its_host_only_and_never_the_path_or_query(kit: Kit) -> None:
    admin = kit.new_session("admin")
    url = "https://hooks.example:8443/CANARY-path/x?CANARY-query=CANARY-value"
    response = submit(
        kit,
        admin,
        "/notifications/channel",
        {"type": "webhook", "url": url, "min_severity": "medium", "enabled": ["true", "false"]},
    )
    saved(response, "channel-saved", "notifications")
    page = html(show(kit, admin))
    assert "CANARY" not in page.text() and "CANARY" not in show(kit, admin).text
    assert "https://hooks.example:8443" in page.text()
    assert "Medium and above" in page.text()
    assert page.by_id("ch-url").get("value") is None
    assert "notification.channel_saved" in actions(kit)


def test_an_unticked_box_turns_the_channel_off(kit: Kit) -> None:
    admin = kit.new_session("admin")
    fields = {"type": "webhook", "url": "https://hooks.example/a", "enabled": "false"}
    saved(submit(kit, admin, "/notifications/channel", fields), "channel-saved", "notifications")
    channel = kit.client.get("/notifications/channel", headers=admin.headers()).json()["channel"]
    assert channel["enabled"] is False


def test_a_blocked_address_is_refused_with_the_field_marked_and_not_filled_back(kit: Kit) -> None:
    admin = kit.new_session("admin")
    url = "http://169.254.169.254/CANARY-blocked-path"  # the metadata address
    response = submit(kit, admin, "/notifications/channel", {"type": "webhook", "url": url})
    page = html(response, 422)
    marked(page, "ch-url")
    assert (
        "The address points to a link-local or cloud metadata address, which is never allowed."
        in page.text()
    )
    assert "CANARY" not in response.text and page.by_id("ch-url").get("value") is None
    assert "notification.channel_saved" not in actions(kit)


def test_an_smtp_password_is_never_filled_back_or_shown(kit: Kit) -> None:
    admin = kit.new_session("admin")
    fields = {
        "type": "smtp",
        "host": "mail.example",
        "security": "starttls",
        "from_address": "driftsniff@example.org",
        "to_addresses": "CANARY-not-an-address",
        "username": "bot",
        "password": SMTP_PASSWORD,
    }
    refused = submit(kit, admin, "/notifications/channel", fields)
    page = html(refused, 422)
    marked(page, "ch-to")
    assert SMTP_PASSWORD not in refused.text
    assert page.by_id("ch-password").get("value") is None
    assert page.by_id("ch-host").get("value") == "mail.example"
    fields["to_addresses"] = "ops@example.org"
    saved(submit(kit, admin, "/notifications/channel", fields), "channel-saved", "notifications")
    again = show(kit, admin)
    assert SMTP_PASSWORD not in again.text
    assert "mail.example:587" in Tags(again.text).text()


def test_test_message_signing_key_and_removal_are_audited(kit: Kit) -> None:
    admin = kit.new_session("admin")
    fields = {"type": "webhook", "url": "https://hooks.example/a"}
    saved(submit(kit, admin, "/notifications/channel", fields), "channel-saved", "notifications")
    # the kit resolves every name to the loopback address, so the test is refused before sending
    tested = html(submit(kit, admin, "/notifications/test", {}))
    assert "The test message was not taken" in tested.text()
    keyed = html(submit(kit, admin, "/notifications/signing-key", {}))
    key = str(keyed.by_id("signing-key").get("value"))
    assert re.fullmatch(r"[0-9a-f]{32,}", key)
    assert key not in show(kit, admin).text
    removed = submit(kit, admin, "/notifications/channel/remove", {})
    saved(removed, "channel-removed", "notifications")
    channel = kit.client.get("/notifications/channel", headers=admin.headers()).json()
    assert channel == {"channel": None}
    done = actions(kit)
    for action in (
        "notification.channel_saved",
        "notification.test",
        "notification.signing_key_shown",
        "notification.channel_removed",
    ):
        assert action in done, action
    no_channel = html(submit(kit, admin, "/notifications/test", {}), 404)
    assert "There is no channel yet" in no_channel.text()


def test_the_post_twins_answer_json_like_put_and_delete(kit: Kit) -> None:
    admin = kit.new_session("admin")
    body = {"type": "webhook", "url": "https://hooks.example/a"}
    posted = kit.client.post("/notifications/channel", headers=admin.headers(), json=body)
    assert posted.status_code == 200 and posted.json()["channel"]["type"] == "webhook"
    removed = kit.client.post("/notifications/channel/remove", headers=admin.headers(), json={})
    assert removed.json() == {"removed": True}
    again = kit.client.post("/notifications/channel/remove", headers=admin.headers(), json={})
    assert again.status_code == 404


# ---- 4. retention and storage -----------------------------------------------------------------


@pytest.mark.parametrize("value", ["29", "366", "ninety", "", "-30", "90.5"])
def test_retention_outside_its_rule_is_refused_with_the_field_marked(kit: Kit, value: str) -> None:
    admin = kit.new_session("admin")
    page = html(submit(kit, admin, "/settings/retention", {"retention_days": value}), 422)
    marked(page, "retention-days")
    assert "Retention was not saved" in page.text()
    assert "must be a whole number from 30 to 365" in page.text()
    assert "retention_days" not in stored(kit)
    assert "settings.retention_days_changed" not in actions(kit)


@pytest.mark.parametrize("value", ["30", "365"])
def test_retention_30_and_365_are_saved(kit: Kit, value: str) -> None:
    admin = kit.new_session("admin")
    saved(
        submit(kit, admin, "/settings/retention", {"retention_days": value}),
        "retention-saved",
        "retention",
    )
    assert stored(kit)["retention_days"] == value
    page = html(kit.client.get("/settings?notice=retention-saved", headers=browser(admin)))
    assert page.by_id("retention-days").get("value") == value
    assert "Retention saved" in page.text()


def test_the_storage_warning_follows_its_rule_too(kit: Kit) -> None:
    admin = kit.new_session("admin")
    for value in ("0", "1001", "x"):
        response = submit(kit, admin, "/settings/storage-warning", {"storage_warning_gb": value})
        marked(html(response, 422), "storage-gb")
    assert "storage_warning_gb" not in stored(kit)
    saved(
        submit(kit, admin, "/settings/storage-warning", {"storage_warning_gb": "7"}),
        "storage-saved",
        "retention",
    )
    assert stored(kit)["storage_warning_gb"] == "7"
    assert html(show(kit, admin)).by_id("storage-gb").get("value") == "7"


def test_an_unknown_field_is_refused_without_repeating_its_name(kit: Kit) -> None:
    admin = kit.new_session("admin")
    odd = "CANARY-odd-field-name"
    for path, fields in (
        ("/settings/retention", {"retention_days": "90", odd: "1"}),
        ("/settings/users", {"username": "ada", "password": NEW_PASSWORD, odd: "1"}),
        ("/tokens", {"name": "x", "scopes": "read", odd: "1"}),
        ("/notifications/channel", {"type": "webhook", "url": "https://hooks.example/b", odd: "1"}),
    ):
        response = submit(kit, admin, path, fields)
        page = html(response, 422)
        assert UNKNOWN_FIELD_TEXT in page.text(), path
        assert odd not in response.text and NEW_PASSWORD not in response.text, path
    assert "retention_days" not in stored(kit)


# ---- 5. users ---------------------------------------------------------------------------------


def test_an_admin_adds_disables_and_enables_a_user_from_the_page(kit: Kit) -> None:
    admin = kit.new_session("admin")
    fields = {"username": "ada", "password": NEW_PASSWORD, "role": "operator"}
    saved(submit(kit, admin, "/settings/users", fields), "user-added", "users")
    page = html(kit.client.get("/settings?notice=user-added", headers=browser(admin)))
    assert "User added" in page.text() and "ada" in page.text()
    assert NEW_PASSWORD not in kit.client.get("/settings", headers=browser(admin)).text

    ada = kit.auth.login("ada", NEW_PASSWORD, "127.0.0.1")
    ada_id = ada.principal.user_id
    saved(submit(kit, admin, f"/settings/users/{ada_id}/disable", {}), "user-disabled", "users")
    assert kit.auth.authenticate(ada.cookie_value) is None
    assert disabled_users(kit) == ["ada"]
    after = html(show(kit, admin))
    assert f"/settings/users/{ada_id}/enable" in {a.get("action") for a in after.attrs("form")}
    saved(submit(kit, admin, f"/settings/users/{ada_id}/enable", {}), "user-enabled", "users")
    assert disabled_users(kit) == []


def test_a_taken_name_is_refused_with_the_name_marked(kit: Kit) -> None:
    admin = kit.new_session("admin")
    fields = {"username": "viewer", "password": NEW_PASSWORD, "role": "viewer"}
    response = submit(kit, admin, "/settings/users", fields)
    page = html(response, 409)
    marked(page, "user-username")
    assert page.by_id("user-username").get("value") == "viewer"
    assert NEW_PASSWORD not in response.text
    assert page.by_id("user-password").get("value") is None
    fields.update(username="ada", password=SHORT_PASSWORD)
    short = submit(kit, admin, "/settings/users", fields)
    marked(html(short, 422), "user-password")


def test_an_admin_cannot_disable_their_own_account_from_the_page(kit: Kit) -> None:
    admin = kit.new_session("admin")
    response = submit(kit, admin, f"/settings/users/{kit.user_ids['admin']}/disable", {})
    page = html(response, 409)
    assert "The user was not disabled" in page.text()
    assert "You cannot disable your own account." in page.text()
    assert disabled_users(kit) == []
    assert kit.auth.authenticate(admin.cookie) is not None


def test_the_last_enabled_admin_cannot_be_disabled_through_the_route(
    kit: Kit, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The guard runs inside the write. A second admin disables the first while the first's own
    request to disable the second is on its way: that request must find the second admin the
    last one enabled, refuse with 409 and change nothing, for JSON and for the page."""
    admin = kit.new_session("admin")
    fields = {"username": "boss", "password": NEW_PASSWORD, "role": "admin"}
    saved(submit(kit, admin, "/settings/users", fields), "user-added", "users")
    boss_id = next(user.user_id for user in kit.auth.list_users() if user.username == "boss")
    service = kit.app.state.admin_settings
    real = service.set_user_disabled

    def raced(user_id: int, **kwargs: Any) -> bool:
        # the other admin's disabling lands first (and ends the first admin's sessions later)
        with kit.store.write() as connection:
            connection.execute(
                sa.update(users).where(users.c.id == kit.user_ids["admin"]).values(disabled=True)
            )
        return bool(real(user_id, **kwargs))

    monkeypatch.setattr(service, "set_user_disabled", raced)
    path = f"/settings/users/{boss_id}/disable"
    as_json = kit.client.post(path, headers=admin.headers(), json={})
    assert as_json.status_code == 409
    assert as_json.json() == {"detail": "at least one admin must stay enabled"}
    with kit.store.write() as connection:
        connection.execute(
            sa.update(users).where(users.c.id == kit.user_ids["admin"]).values(disabled=False)
        )
    page = html(submit(kit, admin, path, {}), 409)
    assert "At least one admin must stay enabled." in page.text()
    assert "boss" not in disabled_users(kit)
    assert "user.disabled" not in actions(kit)


@pytest.mark.parametrize(
    ("action", "fields", "title"),
    [
        ("role", {"role": "viewer"}, "The role was not changed"),
        ("delete", {"confirm": "boss"}, "The user was not deleted"),
    ],
)
def test_the_last_enabled_admin_keeps_the_role_and_the_account_through_the_routes(
    kit: Kit, monkeypatch: pytest.MonkeyPatch, action: str, fields: dict[str, str], title: str
) -> None:
    """Every route that can take an admin away brings its own last-admin test. As for disable,
    the other admin's disabling of the first lands while the first's request is on its way: the
    request finds the second admin the last one enabled, is refused with 409 and changes nothing,
    for JSON and for the page."""
    admin = kit.new_session("admin")
    created = {"username": "boss", "password": NEW_PASSWORD, "role": "admin"}
    saved(submit(kit, admin, "/settings/users", created), "user-added", "users")
    boss_id = next(user.user_id for user in kit.auth.list_users() if user.username == "boss")
    service = kit.app.state.admin_settings
    name = "set_user_role" if action == "role" else "delete_user"
    real = getattr(service, name)

    def raced(*args: Any, **kwargs: Any) -> bool:
        with kit.store.write() as connection:
            connection.execute(
                sa.update(users).where(users.c.id == kit.user_ids["admin"]).values(disabled=True)
            )
        return bool(real(*args, **kwargs))

    def enable_first_admin() -> None:
        with kit.store.write() as connection:
            connection.execute(
                sa.update(users).where(users.c.id == kit.user_ids["admin"]).values(disabled=False)
            )

    monkeypatch.setattr(service, name, raced)
    path = f"/settings/users/{boss_id}/{action}"
    as_json = kit.client.post(path, headers=admin.headers(), json=fields)
    assert as_json.status_code == 409
    assert as_json.json() == {"detail": "at least one admin must stay enabled"}
    enable_first_admin()
    page = html(submit(kit, admin, path, fields), 409)
    assert title in page.text() and "At least one admin must stay enabled." in page.text()
    enable_first_admin()
    with kit.store.read() as connection:
        role = connection.execute(sa.select(users.c.role).where(users.c.id == boss_id)).scalar()
    assert role == "admin"
    assert "user.role_changed" not in actions(kit) and "user.deleted" not in actions(kit)


# ---- 6. CSRF, escaping, policy ----------------------------------------------------------------


def test_every_form_of_the_page_posts_the_csrf_value_and_fails_without_it(kit: Kit) -> None:
    admin = kit.new_session("admin")
    kit.client.post(
        "/notifications/channel",
        headers=admin.headers(),
        json={"type": "webhook", "url": "https://hooks.example/a"},
    )
    page = html(show(kit, admin))
    forms = page.tags
    posts = 0
    for index, (tag, attrs) in enumerate(forms):
        if tag != "form" or attrs.get("method") != "post":
            continue
        posts += 1
        following = forms[index + 1]
        assert following == ("input", {"type": "hidden", "name": "csrf_token", "value": admin.csrf})
    assert posts >= 10  # sign out, two users, two tokens, three channel actions, the channel, ...
    for path, fields in (
        ("/settings/retention", {"retention_days": "90"}),
        ("/settings/users", {"username": "ada", "password": NEW_PASSWORD, "role": "viewer"}),
        ("/tokens", {"name": "x", "scopes": "read"}),
        ("/notifications/channel/remove", {}),
    ):
        response = kit.client.post(path, headers=browser(admin), data=fields)
        assert response.status_code == 403, path
    assert "retention_days" not in stored(kit)


def test_a_hostile_user_name_is_escaped(kit: Kit) -> None:
    admin = kit.new_session("admin")
    fields = {"username": HOSTILE, "password": NEW_PASSWORD, "role": "viewer"}
    response = submit(kit, admin, "/settings/users", fields)
    # the name rule refuses it; the refused page fills it back in, escaped
    page_text = response.text
    assert response.status_code == 422
    assert HOSTILE not in page_text
    assert "&lt;script&gt;" in page_text
    token = submit(kit, admin, "/tokens", {"name": HOSTILE, "scopes": "read"})
    assert token.status_code == 201
    assert HOSTILE not in token.text and HOSTILE not in show(kit, admin).text


def test_the_page_has_no_inline_style_or_script(kit: Kit) -> None:
    text = show(kit, kit.new_session("admin")).text
    assert "style=" not in text and "<style" not in text
    scripts = re.findall(r"<script\b[^>]*>", text)
    assert scripts and all("src=" in script for script in scripts)
    assert not re.search(r"\son[a-z]+=", text)  # no event handler attribute


def test_every_field_of_the_page_has_a_label(kit: Kit) -> None:
    page = Tags(show(kit, kit.new_session("admin")).text)
    labelled = {attrs.get("for") for attrs in page.attrs("label")}
    for tag in ("input", "select", "textarea"):
        for attrs in page.attrs(tag):
            if attrs.get("type") == "hidden":
                continue
            assert attrs.get("id") in labelled, f"unlabelled {tag} {attrs.get('name')}"


def test_the_page_loads_its_stylesheet_after_the_shell(kit: Kit) -> None:
    text = show(kit, kit.new_session("admin")).text
    sheets = re.findall(r'<link rel="stylesheet" href="([^"]+)">', text)
    assert sheets == [
        static_url("vendor/inter/inter.css"),
        static_url("app.css"),
        static_url("summary-head.css"),
        static_url("settings.css"),
    ]
    css = kit.client.get("/static/settings.css")
    assert css.status_code == 200
    for rule in (".settings-pair", ".meter__fill", ".settings-form__fields", ".settings-sub"):
        assert rule in css.text, rule


def test_a_user_who_signs_in_after_a_disable_is_refused(kit: Kit) -> None:
    admin = kit.new_session("admin")
    viewer = kit.user_ids["viewer"]
    saved(submit(kit, admin, f"/settings/users/{viewer}/disable", {}), "user-disabled", "users")
    login = kit.client.post("/login", data={"username": "viewer", "password": CORRECT})
    assert login.status_code == 401
    kit.client.cookies.clear()


# ---- carry-overs of the PR 108 notes (review) -----------------------------

ONCE_SCRIPT = f'<script src="{static_url("settings-once.js")}" defer></script>'


def test_every_number_field_carries_the_bounds_the_server_checks(kit: Kit) -> None:
    page = html(show(kit, kit.new_session("admin")))
    inputs = page.attrs("input")
    numbers = {str(attrs.get("id")) for attrs in inputs if attrs.get("type") == "number"}
    assert numbers == {"retention-days", "storage-gb", "token-expiry", "ch-port"}
    for field_id, low, high in (
        ("retention-days", MIN_RETENTION_DAYS, MAX_RETENTION_DAYS),
        ("storage-gb", MIN_STORAGE_WARNING_GB, MAX_STORAGE_WARNING_GB),
        ("token-expiry", 1, MAX_EXPIRY_DAYS),
        ("ch-port", 1, 65535),
    ):
        attrs = page.by_id(field_id)
        assert (attrs.get("min"), attrs.get("max")) == (str(low), str(high)), field_id
    assert (MIN_RETENTION_DAYS, MAX_RETENTION_DAYS) == (30, 365)
    assert (MIN_STORAGE_WARNING_GB, MAX_STORAGE_WARNING_GB) == (1, 1000)


def test_the_channel_type_error_is_linked_to_its_radio_group(kit: Kit) -> None:
    # the Send through radios refuse an unknown kind; the fieldset names the error and the
    # error sits inside the group, so a screen reader reaches it from the radios
    admin = kit.new_session("admin")
    refused = submit(kit, admin, "/notifications/channel", {"type": "fax"})
    html(refused, 422)
    assert 'aria-describedby="ch-type-error"' in refused.text
    assert '<span class="error" id="ch-type-error">' in refused.text
    assert "type must be one of" in refused.text


def test_a_refused_channel_does_not_fill_the_smtp_login_back_in(kit: Kit) -> None:
    admin = kit.new_session("admin")
    fields = {
        "type": "smtp",
        "host": "mail.example",
        "security": "starttls",
        "from_address": "driftsniff@example.org",
        "to_addresses": "ops@example.org",
        "username": "bot",
        "password": SMTP_PASSWORD,
    }
    saved(submit(kit, admin, "/notifications/channel", fields), "channel-saved", "notifications")
    # the plain page offers the stored login, so a password can be kept for the same login
    assert html(show(kit, admin)).by_id("ch-username").get("value") == "bot"
    typed = "CANARY-typed-login"
    changed = {**fields, "username": typed, "to_addresses": "not-an-address"}
    refused = submit(kit, admin, "/notifications/channel", changed)
    page = html(refused, 422)
    marked(page, "ch-to")
    # neither what was typed nor the stored login: the field is empty, like the password
    assert page.by_id("ch-username").get("value") is None
    assert typed not in refused.text
    assert page.by_id("ch-host").get("value") == "mail.example"  # other fields still come back


def test_a_show_once_answer_turns_a_reload_into_the_plain_page(kit: Kit) -> None:
    admin = kit.new_session("admin")
    made = submit(kit, admin, "/tokens", {"name": "backup-report", "scopes": "read"})
    assert made.status_code == 201 and ONCE_SCRIPT in made.text
    webhook = {"type": "webhook", "url": "https://hooks.example/a"}
    saved(submit(kit, admin, "/notifications/channel", webhook), "channel-saved", "notifications")
    for path in ("/notifications/signing-key", "/notifications/test"):
        answer = submit(kit, admin, path, {})
        assert answer.status_code == 200 and ONCE_SCRIPT in answer.text, path
    # the plain page, a redirect target and a refused form post nothing on a reload
    assert ONCE_SCRIPT not in show(kit, admin).text
    noticed = kit.client.get("/settings?notice=token-revoked", headers=browser(admin))
    assert ONCE_SCRIPT not in noticed.text
    refused = submit(kit, admin, "/settings/retention", {"retention_days": "29"})
    assert refused.status_code == 422 and ONCE_SCRIPT not in refused.text
    script = kit.client.get("/static/settings-once.js")
    assert script.status_code == 200
    assert "javascript" in script.headers["content-type"]
    assert 'window.history.replaceState(null, "", "/settings");' in script.text
    for banned in ("fetch(", "XMLHttpRequest", "innerHTML", "eval(", "location.reload"):
        assert banned not in script.text, banned


# ---- 5b. a user's own page: role and delete ----------------------------------------------------


def test_manage_opens_the_page_of_a_user_with_role_and_delete(kit: Kit) -> None:
    admin = kit.new_session("admin")
    viewer_id = kit.user_ids["viewer"]
    settings_page = html(show(kit, admin))
    links = {str(attrs.get("href")) for attrs in settings_page.attrs("a")}
    assert f"/settings/users/{viewer_id}" in links
    # your own row has no Manage link, like it has no disable form
    assert f"/settings/users/{kit.user_ids['admin']}" not in links
    page = html(kit.client.get(f"/settings/users/{viewer_id}", headers=browser(admin)))
    forms = {attrs.get("action") for attrs in page.attrs("form")}
    assert forms >= {f"/settings/users/{viewer_id}/role", f"/settings/users/{viewer_id}/delete"}
    assert page.by_id("confirm-name").get("value") is None
    assert "Type viewer to confirm" in page.text()


def test_your_own_page_offers_neither_a_role_nor_a_delete(kit: Kit) -> None:
    admin = kit.new_session("admin")
    page = html(kit.client.get(f"/settings/users/{kit.user_ids['admin']}", headers=browser(admin)))
    assert not [a for a in page.attrs("form") if "/settings/users/" in str(a.get("action"))]
    assert "You cannot change your own role or delete your own account." in page.text()


def test_a_role_is_changed_and_a_user_deleted_from_the_page(kit: Kit) -> None:
    admin = kit.new_session("admin")
    viewer_id = kit.user_ids["viewer"]
    response = submit(kit, admin, f"/settings/users/{viewer_id}/role", {"role": "operator"})
    saved(response, "user-role-changed", "users")
    assert (
        "Role changed"
        in html(kit.client.get("/settings?notice=user-role-changed", headers=browser(admin))).text()
    )
    response = submit(kit, admin, f"/settings/users/{viewer_id}/delete", {"confirm": "viewer"})
    saved(response, "user-deleted", "users")
    assert actions(kit)[-2:] == ["user.role_changed", "user.deleted"]


def test_a_wrong_name_marks_the_confirm_field_and_is_not_filled_back(kit: Kit) -> None:
    admin = kit.new_session("admin")
    viewer_id = kit.user_ids["viewer"]
    response = submit(kit, admin, f"/settings/users/{viewer_id}/delete", {"confirm": "CANARY-x"})
    page = html(response, 422)
    marked(page, "confirm-name")
    assert "Type the user name exactly as it is shown to delete the user." in page.text()
    assert "The user was not deleted" in page.text() and "CANARY-x" not in response.text
    assert page.by_id("confirm-name").get("value") is None


def test_a_bad_role_marks_the_role_field_and_a_user_with_work_is_kept(kit: Kit) -> None:
    admin = kit.new_session("admin")
    viewer_id = kit.user_ids["viewer"]
    page = html(submit(kit, admin, f"/settings/users/{viewer_id}/role", {"role": "root"}), 422)
    marked(page, "user-role")
    assert "The role must be one of: viewer, operator, admin." in page.text()
    with kit.store.write() as connection:
        connection.execute(
            sa.insert(path_mutes).values(
                workspace_id=1,
                resource="networks",
                path_pattern="name",
                user_id=viewer_id,
                created_at="2026-12-15T10:00:00Z",
            )
        )
    response = submit(kit, admin, f"/settings/users/{viewer_id}/delete", {"confirm": "viewer"})
    page = html(response, 409)
    assert "The user was not deleted" in page.text()
    assert "disable the user instead" in page.text()


def test_saving_the_same_role_says_nothing_changed(kit: Kit) -> None:
    admin = kit.new_session("admin")
    viewer_id = kit.user_ids["viewer"]
    before = actions(kit)
    response = submit(kit, admin, f"/settings/users/{viewer_id}/role", {"role": "viewer"})
    saved(response, "user-role-unchanged", "users")
    page = html(kit.client.get("/settings?notice=user-role-unchanged", headers=browser(admin)))
    assert "Role unchanged" in page.text() and "Role changed" not in page.text()
    assert actions(kit) == before


def test_a_deleted_users_name_marks_the_user_name_field(kit: Kit) -> None:
    admin = kit.new_session("admin")
    viewer_id = kit.user_ids["viewer"]
    saved(
        submit(kit, admin, f"/settings/users/{viewer_id}/delete", {"confirm": "viewer"}),
        "user-deleted",
        "users",
    )
    fields = {"username": "viewer", "password": NEW_PASSWORD, "role": "viewer"}
    page = html(submit(kit, admin, "/settings/users", fields), 422)
    marked(page, "user-username")
    assert "This name belonged to a deleted user; choose another." in page.text()
