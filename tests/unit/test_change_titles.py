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
    assert change_title(STORED, worst("rules", "order_changed"), 1) == (
        "Rules order changed on zabbix-authentication"
    )


@pytest.mark.parametrize(
    ("path", "kind", "name", "expected"),
    [
        # a label that already ends with "order" does not say it twice
        ("boot.order", "order_changed", "vm-db-01", "Order changed on vm-db-01"),
        ("rules", "order_changed", None, "Rules order changed"),
        ("", "order_changed", None, "Order changed"),
        ("rules.3", "moved", "vm-db-01", "Rules entry 4 moved on vm-db-01"),
        ("rules.3", "moved", None, "Rules entry 4 moved"),
    ],
)
def test_a_reorder_and_a_moved_entry_name_the_list_and_the_object(
    path: str, kind: str, name: str | None, expected: str
) -> None:
    assert change_title(STORED, worst(path, kind, name), 1) == expected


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
        # ordinary words that start or end like a short name stay ordinary words
        ("capitalCity", "Capital city"),
        ("shipName", "Ship name"),
        ("pins", "Pins"),
        ("groups", "Groups"),
        ("upsets", "Upsets"),
        # a certificate pin is not a PIN
        ("tls_pin", "TLS pin"),
    ],
)
def test_short_names_are_written_in_capitals(path: str, label: str) -> None:
    assert field_label(path) == label


@pytest.mark.parametrize(
    ("path", "label"),
    [
        ("residentVms", "Resident VMs"),
        ("vms", "VMs"),
        ("aclRoleIds", "ACL role IDs"),
        ("vpnServerIds", "VPN server IDs"),
        ("allowlist_external_urls", "Allowlist external URLs"),
        ("VDIs", "VDIs"),
    ],
)
def test_a_short_name_with_an_s_is_its_plural(path: str, label: str) -> None:
    assert field_label(path) == label


@pytest.mark.parametrize(
    ("path", "label"),
    [
        ("allowedIpv4Addresses", "Allowed IPv4 addresses"),
        ("IPv4Addresses", "IPv4 addresses"),
        ("IPv6DefaultGateway", "IPv6 default gateway"),
        ("ipv4_dhcp", "IPv4 DHCP"),
        ("eth_ipv6_enable", "Eth IPv6 enable"),
        ("SSDP.NotifyIPv6Scope", "Notify IPv6 scope"),
        ("OAuthSettings.OAuthClaimName", "OAuth claim name"),
        # run together with a lower-case word
        ("ipv4gateway", "IPv4 gateway"),
        ("attributes.ipv6address", "IPv6 address"),
        ("additional_ipv4addresses", "Additional IPv4 addresses"),
        # units
        ("MemorySummary.TotalSystemMemoryGiB", "Total system memory GiB"),
        ("SpeedMbps", "Speed Mbps"),
        ("link_gbps", "Link Gbps"),
        ("bufferKiB", "Buffer KiB"),
        ("cpuMhz", "CPU MHz"),
        ("radioGHz", "Radio GHz"),
    ],
)
def test_a_short_name_with_its_own_casing_keeps_it(path: str, label: str) -> None:
    assert field_label(path) == label


@pytest.mark.parametrize(
    ("path", "label"),
    [
        ("jsonData.tlsAuthWithCACert", "TLS auth with CA cert"),
        ("TLSConfig.TLSSkipVerify", "TLS skip verify"),
        ("TLSConfig.TLSCACert", "TLS CA cert"),
        ("PermanentMACAddress", "Permanent MAC address"),
        ("DHCPv4.UseDNSServers", "Use DNS servers"),
        ("folderUID", "Folder UID"),
        ("jsonData.allowDangerousHTTPMethods", "Allow dangerous HTTP methods"),
        ("SNMP.EnableSNMPv3", "Enable SNMPv3"),
        ("QWebSSLPort", "QWeb SSL port"),
        ("$poolId", "$pool ID"),
        ("net[n]", "Net[n]"),
        ("eth0", "Eth0"),
    ],
)
def test_a_run_of_capitals_ends_before_the_capital_of_the_next_word(path: str, label: str) -> None:
    assert field_label(path) == label
