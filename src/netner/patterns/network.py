"""Regex patterns for network-related entities: IPv4, IPv6, MAC, SUBNET, PORT, INTERFACE_NAME."""

from __future__ import annotations

import re

from netner.entities import EntityType

# IPv4: 4 octets 0-255, not preceded/followed by a digit or dot
_IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_PATTERN = rf"(?<![.\d]){_IPV4_OCTET}(?:\.{_IPV4_OCTET}){{3}}(?![.\d/])"

# Subnet: IPv4 with CIDR prefix length /0-/32
_SUBNET_PATTERN = rf"(?<![.\d]){_IPV4_OCTET}(?:\.{_IPV4_OCTET}){{3}}/(?:3[0-2]|[12]?\d)(?!\d)"

# IPv6: full, compressed, and mixed forms
# We match common forms: full 8-group, compressed with ::, and mixed IPv6/IPv4
_IPV6_SEGMENT = r"[0-9a-fA-F]{1,4}"
_IPV6_PATTERNS = [
    # Full form: 8 groups
    rf"(?:{_IPV6_SEGMENT}:){{7}}{_IPV6_SEGMENT}",
    # Compressed with :: (various positions)
    rf"(?:{_IPV6_SEGMENT}:){{1,7}}:",
    rf"(?:{_IPV6_SEGMENT}:){{1,6}}:{_IPV6_SEGMENT}",
    rf"(?:{_IPV6_SEGMENT}:){{1,5}}(?::{_IPV6_SEGMENT}){{1,2}}",
    rf"(?:{_IPV6_SEGMENT}:){{1,4}}(?::{_IPV6_SEGMENT}){{1,3}}",
    rf"(?:{_IPV6_SEGMENT}:){{1,3}}(?::{_IPV6_SEGMENT}){{1,4}}",
    rf"(?:{_IPV6_SEGMENT}:){{1,2}}(?::{_IPV6_SEGMENT}){{1,5}}",
    rf"{_IPV6_SEGMENT}:(?::{_IPV6_SEGMENT}){{1,6}}",
    rf":(?::{_IPV6_SEGMENT}){{1,7}}",
    # :: alone
    r"::",
]
_IPV6_COMBINED = r"(?:" + r"|".join(_IPV6_PATTERNS) + r")"
_IPV6_FULL_PATTERN = rf"(?<![:\w]){_IPV6_COMBINED}(?![:\w])"

# MAC Address: colon-separated, hyphen-separated, or dot-separated (Cisco)
_MAC_PATTERN = (
    r"(?<![:\w])"
    r"(?:"
    r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"  # aa:bb:cc:dd:ee:ff
    r"|(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}"  # aa-bb-cc-dd-ee-ff
    r"|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}"  # aabb.ccdd.eeff
    r")"
    r"(?![:\w])"
)

# Port: contextual — "port 80", "port=8080", "tcp/80", "udp/443"
# NOTE: we intentionally do NOT match bare ":443" since that produces too many false positives
# with timestamps, BGP communities, etc.
_PORT_PATTERN = (
    r"(?:"
    r"(?:(?:tcp|udp|TCP|UDP)/\d{1,5})"
    r"|(?:[Pp]ort\s*[=:]?\s*\d{1,5})"
    r")"
)

# Interface names: Cisco, Juniper, Linux styles
_INTERFACE_PATTERN = (
    r"(?<!\w)"
    r"(?:"
    r"(?:(?:GigabitEthernet|FastEthernet|TenGigabitEthernet|TwentyFiveGigE"
    r"|FortyGigabitEthernet|HundredGigE|Ethernet|Serial|Loopback|Tunnel"
    r"|Vlan|BVI|Port-channel|Bundle-Ether|Management|mgmt|Null)"
    r"(?:\d+(?:[/.:]\d+)*))"
    r"|(?:(?:ge|xe|et|fe|ae|lo|em|fxp|irb|vme|st|reth)"
    r"-\d+(?:[/.:]\d+)*)"
    r"|(?:(?:eth|ens|enp|eno|wlan|br|bond|veth|docker|tun|tap|wg)"
    r"\d+(?:\.\d+)?)"
    r")"
    r"(?!\w)"
)

NETWORK_PATTERNS: dict[EntityType, re.Pattern[str]] = {
    EntityType.SUBNET: re.compile(_SUBNET_PATTERN),
    EntityType.IPV4: re.compile(_IPV4_PATTERN),
    EntityType.IPV6: re.compile(_IPV6_FULL_PATTERN),
    EntityType.MAC_ADDRESS: re.compile(_MAC_PATTERN),
    EntityType.PORT: re.compile(_PORT_PATTERN),
    EntityType.INTERFACE_NAME: re.compile(_INTERFACE_PATTERN),
}
