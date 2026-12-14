"""The words the server sends a person: customer wording, never a status code or an internal term.

Each test pins one sentence or badge a user sees, so a later change of it is deliberate.
"""

from types import SimpleNamespace

import pytest

from driftsniff.notify.config import ChannelConfigError, parse_smtp, validate_webhook_url
from driftsniff.sources.probe import ProbeRow
from driftsniff.web.csrf import EXPIRED_TEXT, EXPIRED_TITLE
from driftsniff.web.dashboard import AUDIT_VERBS
from driftsniff.web.settings_page import channel_failure
from driftsniff.web.source_pages import coverage_row, probe_row


def stored(status: str) -> SimpleNamespace:
    return SimpleNamespace(last_status=status, last_ok_at=None, stale_since=None, object_count=3)


@pytest.mark.parametrize(
    ("status", "text"),
    [
        ("200", "Answered"),
        ("403", "No permission (403)"),
        ("404", "Not on this version (404)"),
        ("500", "Failed (500)"),
        ("error", "Failed"),
    ],
)
def test_the_coverage_and_test_badges_speak_in_words(status: str, text: str) -> None:
    assert coverage_row("unifi", "networks", stored(status), turned_off=False).text == text
    assert probe_row("unifi", ProbeRow("networks", status)).text == text


def test_no_badge_or_note_says_http_or_controller() -> None:
    for status in ("200", "403", "404", "502", "error"):
        for row in (
            coverage_row("unifi", "networks", stored(status), turned_off=False),
            probe_row("unifi", ProbeRow("networks", status)),
        ):
            assert "HTTP" not in row.text
            assert "controller" not in row.note
    assert "system" in coverage_row("unifi", "networks", stored("404"), turned_off=False).note


def test_the_expired_form_page_does_not_repeat_its_title() -> None:
    assert EXPIRED_TITLE == "This form expired"
    assert EXPIRED_TEXT == "Go back, reload the page and send the form again."


def test_the_activity_words_use_the_names_of_the_page() -> None:
    assert AUDIT_VERBS["source.push_key"] == "made a new sender key for source"
    assert AUDIT_VERBS["retention.run"] == "ran the daily clean-up"


def test_an_empty_webhook_address_asks_for_the_address() -> None:
    with pytest.raises(ChannelConfigError) as caught:
        validate_webhook_url("   ")
    failure = channel_failure(str(caught.value))
    assert failure.fields["url"] == (
        "The address is empty: enter the full address, starting with https://."
    )


def test_a_refused_recipient_is_named_and_the_field_is_marked() -> None:
    fields = {
        "host": "mail.example",
        "port": "587",
        "security": "starttls",
        "from_address": "driftsniff@example.com",
        "to_addresses": "ops@example.com, not-an-address",
    }
    with pytest.raises(ChannelConfigError) as caught:
        parse_smtp(fields)
    failure = channel_failure(str(caught.value))
    expected = '"not-an-address" is not a mail address; separate the addresses with commas.'
    assert failure.fields == {"to_addresses": expected}


def test_a_very_long_refused_address_is_shortened_in_the_message() -> None:
    fields = {
        "host": "mail.example",
        "port": "587",
        "security": "starttls",
        "from_address": "x" * 300,
        "to_addresses": "ops@example.com",
    }
    with pytest.raises(ChannelConfigError) as caught:
        parse_smtp(fields)
    assert len(str(caught.value)) < 140
    assert "…" in str(caught.value)
