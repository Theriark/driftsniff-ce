"""The title of a change: its most severe item and the count of the rest, instead of the stored
summary that read the same for every change of a size; and short names in capitals.
"""

import pytest

from driftsniff.changes.titles import change_title, field_label
from driftsniff.changes.views import WorstItem

STORED = "3 changes in 3 resource types, highest severity critical"


def worst(
    path: str,
    kind: str = "modified",
    name: str | None = "zabbix-authentication",
    field_class: str = "config",
) -> WorstItem:
    return WorstItem("zabbix-authentication", path, kind, name, field_class)


def test_the_title_names_the_worst_item_its_object_and_the_rest() -> None:
    title = change_title(STORED, worst("passwd_min_length"), 3)
    assert title == "Passwd min length changed on zabbix-authentication, and 2 more"


def test_a_change_of_one_item_has_no_count() -> None:
    assert change_title(STORED, worst("name"), 1) == "Name changed on zabbix-authentication"


def test_a_secret_says_so_and_a_nameless_object_is_left_out() -> None:
    assert change_title(STORED, worst("password", field_class="secret", name=None), 2) == (
        "Password (secret) changed, and 1 more"
    )


@pytest.mark.parametrize(
    ("kind", "expected"),
    [("added", "office-wlan added"), ("removed", "office-wlan removed")],
)
def test_a_whole_object_is_named_by_the_object(kind: str, expected: str) -> None:
    assert change_title(STORED, worst("", kind, "office-wlan"), 1) == expected


def test_a_schema_drift_and_a_reorder_read_in_words() -> None:
    assert change_title(STORED, worst("", "schema_drift"), 4) == (
        "New fields appeared with this version, and 3 more"
    )
    assert change_title(STORED, worst("rules", "order_changed"), 1) == "Rules order changed"


def test_a_change_without_a_stored_item_keeps_its_stored_summary() -> None:
    assert change_title(STORED, None, 0) == STORED


@pytest.mark.parametrize(
    ("path", "label"),
    [
        ("vlan_id", "VLAN ID"),
        ("vlanId", "VLAN ID"),
        ("mac_address", "MAC address"),
        ("ssid", "SSID"),
        ("redirect_url", "Redirect URL"),
        ("dhcp_relay_ip", "DHCP relay IP"),
        ("ssh-enabled", "SSH enabled"),
        ("secureBoot", "Secure boot"),
    ],
)
def test_short_names_are_written_in_capitals(path: str, label: str) -> None:
    assert field_label(path) == label
