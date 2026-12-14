"""The words of a change: field labels, change kinds and the one-line title of a change.

The page modules and the dashboard share them, so a change reads the same on every page. Nothing
here reads the database; the caller hands over the stored item that leads a change.
"""

from typing import Final

from driftsniff.changes.views import WorstItem

KIND_LABELS: Final = {
    "added": "Added",
    "removed": "Removed",
    "modified": "Changed",
    "moved": "Moved",
    "order_changed": "Order changed",
    "schema_drift": "New fields",
}

# Readable labels of the field names both type tables keep (our own table, nothing ported).
# The last segment of a path is looked up here; a name that is not here is spelled out.
FIELD_LABELS: Final = {
    "": "Whole object",
    "securityConfiguration.type": "Security type",
    "securityConfiguration.passphrase": "Passphrase",
    "network.networkId": "Network",
    "clientIsolationEnabled": "Client isolation",
    "hideName": "Hidden name",
    "broadcastingFrequenciesGHz": "Frequencies",
    "name": "Name",
    "name_label": "Name",
    "name_description": "Description",
    "description": "Description",
    "enabled": "Enabled",
    "security": "Security",
    "security_type": "Security type",
    "passphrase": "Passphrase",
    "x_passphrase": "Passphrase",
    "hidden": "Hidden",
    "band": "Band",
    "vlan": "VLAN",
    "action": "Action",
    "position": "Position",
    "order": "Order",
    "mtu": "MTU",
    "MTU": "MTU",
    "secureBoot": "Secure boot",
    "auto_poweron": "Auto power on",
    "high_availability": "High availability",
    "HA_enabled": "High availability",
    "permission": "Permission",
    "email": "Email",
    "username": "User name",
    "allowUnauthorized": "Allow unauthorized certificates",
    "readOnly": "Read only",
    "retention": "Retention",
    "reportRecipients": "Report recipients",
    "cron": "Schedule",
    "timezone": "Time zone",
    "remotes": "Backup repositories",
    "supplementalPacks": "Supplemental packs",
    "version": "Version",
    "firmware": "Firmware",
    "model": "Model",
    "tags": "Tags",
    "notes": "Notes",
    "shared_secret": "Shared secret",
    "x_shared_secret": "Shared secret",
    "psk": "Pre-shared key",
    "ip": "IP address",
    "subnet": "Subnet",
    "gateway": "Gateway",
    "dns": "DNS servers",
}

# Short names written in capitals wherever a field name is spelled out: "vlan_id" reads VLAN ID,
# not Vlan id.
ACRONYMS: Final = frozenset(
    {
        "id",
        "ip",
        "ipv4",
        "ipv6",
        "mac",
        "url",
        "uri",
        "ssid",
        "vlan",
        "dns",
        "dhcp",
        "ntp",
        "snmp",
        "ssh",
        "tls",
        "ssl",
        "api",
        "uuid",
        "cpu",
        "vm",
        "vms",
        "wan",
        "lan",
        "vpn",
        "nat",
        "mtu",
        "acl",
        "acls",
        "http",
        "https",
        "smb",
        "nfs",
        "iscsi",
        "ldap",
        "sso",
        "mfa",
        "ttl",
        "udp",
        "tcp",
        "icmp",
        "poe",
        "ups",
        "bmc",
        "ipmi",
        "smtp",
        "pin",
        "otp",
        "cidr",
    }
)


def _word(word: str) -> str:
    """One spelled-out word, in capitals when it is a known short name."""
    return word.upper() if word.lower() in ACRONYMS else word


def _spell_out(name: str) -> str:
    """A field name as words: ``secureBoot`` and ``secure_boot`` both read Secure boot.

    A known short name is written in capitals: ``vlanId`` reads VLAN ID, ``mac_address`` MAC
    address.
    """
    letters: list[str] = []
    previous = ""
    for character in name:
        if character in "_-":
            letters.append(" ")
        elif character.isupper() and previous and (previous.islower() or previous.isdigit()):
            letters.append(" " + character.lower())
        else:
            letters.append(character)
        previous = character
    words = [_word(word) for word in "".join(letters).split()]
    text = " ".join(words)
    return text[:1].upper() + text[1:]


def field_label(path: str) -> str:
    """The readable label of a field path (the last segment names the field).

    A list member such as ``dns.1`` reads as its list field with the position; a whole-object
    item (empty path) reads Whole object; a path of several paths (schema drift) is left to
    :func:`item_summary`.
    """
    clean = path.strip()
    if clean in FIELD_LABELS:
        return FIELD_LABELS[clean]
    segments = [part for part in clean.replace("/", ".").split(".") if part]
    if not segments:
        return FIELD_LABELS[""]
    last = segments[-1]
    if last.isdigit() and len(segments) > 1:
        return f"{field_label('.'.join(segments[:-1]))}, entry {int(last) + 1}"
    if last in FIELD_LABELS:
        return FIELD_LABELS[last]
    return _spell_out(last) or clean


def kind_label(change_kind: str) -> str:
    """What the item did, in one or two words; an unknown kind is spelled out."""
    return KIND_LABELS.get(change_kind, _spell_out(change_kind))


def change_title(summary: str, worst: WorstItem | None, item_count: int) -> str:
    """The title of a change: what its most severe item did, and how many more there are.

    ``Name changed on office-wlan, and 2 more`` instead of the stored summary, which reads the
    same for every change of a size. A change without a stored item keeps its stored summary.
    """
    if worst is None:
        return summary
    if worst.change_kind == "schema_drift":
        head = "New fields appeared with this version"
    elif worst.change_kind in ("moved", "order_changed"):
        head = f"{field_label(worst.path) if worst.path.strip() else 'Order'} order changed"
    elif worst.path.strip() == "":
        subject = worst.object_name or "An object"
        head = f"{subject} {kind_label(worst.change_kind).lower()}"
    else:
        label = field_label(worst.path)
        secret = " (secret)" if worst.field_class == "secret" else ""
        head = f"{label}{secret} {kind_label(worst.change_kind).lower()}"
        if worst.object_name:
            head = f"{head} on {worst.object_name}"
    more = item_count - 1
    if more <= 0:
        return head
    return f"{head}, and {more} more"
