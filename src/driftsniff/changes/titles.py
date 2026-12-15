"""The words of a change: field labels, change kinds and the one-line title of a change.

The page modules and the dashboard share them, so a change reads the same on every page. Nothing
here reads the database; the caller hands over the stored item that leads a change.
"""

import re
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
        "wan",
        "lan",
        "vpn",
        "nat",
        "mtu",
        "acl",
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
        "otp",
        "ca",
        "cidr",
    }
)


# Short names and units with their own casing; they also hold together as one word in a field
# name.
CASINGS: Final = {
    "ipv4": "IPv4",
    "ipv6": "IPv6",
    "oauth": "OAuth",
    "kib": "KiB",
    "mib": "MiB",
    "gib": "GiB",
    "tib": "TiB",
    "mbps": "Mbps",
    "gbps": "Gbps",
    "mhz": "MHz",
    "ghz": "GHz",
}

# The words of a field name: a casing above (ipv4 and ipv6 also before a lower-case word, as in
# ipv4gateway); a short name with its version (SNMPv3) or plural (VDIs) as written; one capital
# before a word (QWeb) as written; a run of capitals (CACert gives CA, then Cert); a word with an
# optional capital first, digits staying with the word they follow (eth0, sha256); or other
# characters ($, [n]), which keep to the words next to them. Underscores, dashes and spaces only
# separate.
_WORDS: Final = re.compile(
    r"(?i:ipv[46])(?![0-9])"
    r"|(?i:oauth|[kmgt]ib|[mg]bps|[mg]hz)(?![a-z0-9])"
    r"|[A-Z]{2,}v[0-9]+[a-z]?(?![a-z])"
    r"|[A-Z]{2,}s(?![a-z])"
    r"|(?<![A-Z])[A-Z][A-Z][a-z]+"
    r"|[A-Z]+[0-9]*(?![a-z])"
    r"|[A-Z]?[a-z0-9]+"
    r"|[^A-Za-z0-9_\s-]+"
)


def _word(word: str) -> str:
    """One spelled-out word: a known short name in capitals, its plural with a small s.

    ``vlan`` reads VLAN, ``vms`` VMs and a run of two, ``TLSCA``, TLS CA; a word the field name
    writes with more than one capital (FQDN, SNMPv3) stays as written; any other word is lower
    case.
    """
    lower = word.lower()
    if lower in CASINGS:
        return CASINGS[lower]
    if lower in ACRONYMS:
        return lower.upper()
    if lower.endswith("s") and lower[:-1] in ACRONYMS:
        return f"{lower[:-1].upper()}s"
    if word.isupper():
        for cut in range(2, len(lower) - 1):
            if lower[:cut] in ACRONYMS and lower[cut:] in ACRONYMS:
                return f"{word[:cut]} {word[cut:]}"
    if sum(character.isupper() for character in word) > 1:
        return word
    return lower


def _spell_out(name: str) -> str:
    """A field name as words: ``secureBoot`` and ``secure_boot`` both read Secure boot.

    A known short name is written in capitals: ``vlanId`` reads VLAN ID, ``mac_address`` MAC
    address, ``tlsAuthWithCACert`` TLS auth with CA cert.
    """
    text = ""
    glue = True
    for match in _WORDS.finditer(name):
        word = match.group()
        if not word[0].isalnum():
            text += word
            glue = True
            continue
        text += ("" if glue else " ") + _word(word)
        glue = False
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


def _on(head: str, object_name: str | None) -> str:
    """The head of a title with the object it happened on, when the object has a name."""
    return f"{head} on {object_name}" if object_name else head


def change_title(summary: str, worst: WorstItem | None, item_count: int) -> str:
    """The title of a change: what its most severe item did, and how many more there are.

    ``Name changed on office-wlan, and 2 more`` instead of the stored summary, which reads the
    same for every change of a size. A change without a stored item keeps its stored summary.
    """
    if worst is None:
        return summary
    if worst.change_kind == "schema_drift":
        head = "New fields appeared with this version"
    elif worst.change_kind == "order_changed":
        label = field_label(worst.path) if worst.path.strip() else ""
        if not label:
            head = "Order changed"
        elif label.lower().endswith("order"):
            head = f"{label} changed"
        else:
            head = f"{label} order changed"
        head = _on(head, worst.object_name)
    elif worst.change_kind == "moved":
        label = field_label(worst.path).replace(", entry ", " entry ") if worst.path.strip() else ""
        head = _on(f"{label or 'An entry'} moved", worst.object_name)
    elif worst.path.strip() == "":
        subject = worst.object_name or "An object"
        head = f"{subject} {kind_label(worst.change_kind).lower()}"
    else:
        label = field_label(worst.path)
        secret = " (secret)" if worst.field_class == "secret" else ""
        head = _on(f"{label}{secret} {kind_label(worst.change_kind).lower()}", worst.object_name)
    more = item_count - 1
    if more <= 0:
        return head
    return f"{head}, and {more} more"
