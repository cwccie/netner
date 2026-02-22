"""Tests for individual regex patterns — positive and negative cases."""

from __future__ import annotations

import pytest

from netner.entities import EntityType
from netner.patterns.identity import IDENTITY_PATTERNS
from netner.patterns.network import NETWORK_PATTERNS
from netner.patterns.security import SECURITY_PATTERNS


class TestIPv4Pattern:
    pattern = NETWORK_PATTERNS[EntityType.IPV4]

    @pytest.mark.parametrize(
        "ip",
        [
            "192.168.1.1",
            "10.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "1.2.3.4",
            "172.16.0.1",
        ],
    )
    def test_valid_ipv4(self, ip: str) -> None:
        assert self.pattern.search(f"host {ip} is up") is not None

    @pytest.mark.parametrize(
        "text",
        [
            "256.1.1.1",
            "1.2.3.999",
            "1.2.3",
            "1.2.3.4.5",
            "not-an-ip",
        ],
    )
    def test_invalid_ipv4(self, text: str) -> None:
        match = self.pattern.search(text)
        if match:
            # If there's a match, ensure it doesn't match the full invalid string
            assert match.group(0) != text


class TestIPv6Pattern:
    pattern = NETWORK_PATTERNS[EntityType.IPV6]

    @pytest.mark.parametrize(
        "ip",
        [
            "2001:db8::1",
            "fe80::1",
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "::1",
        ],
    )
    def test_valid_ipv6(self, ip: str) -> None:
        match = self.pattern.search(f"addr {ip} seen")
        assert match is not None, f"Failed to match: {ip}"

    @pytest.mark.parametrize(
        "text",
        [
            "not:an:ipv6",
            "zzzz::1",
        ],
    )
    def test_invalid_ipv6(self, text: str) -> None:
        match = self.pattern.search(text)
        if match:
            assert match.group(0) != text


class TestMACPattern:
    pattern = NETWORK_PATTERNS[EntityType.MAC_ADDRESS]

    @pytest.mark.parametrize(
        "mac",
        [
            "aa:bb:cc:dd:ee:ff",
            "AA:BB:CC:DD:EE:FF",
            "00:1A:2B:3C:4D:5E",
            "00-1A-2B-3C-4D-5E",
            "001A.2B3C.4D5E",
        ],
    )
    def test_valid_mac(self, mac: str) -> None:
        assert self.pattern.search(f"MAC {mac}") is not None

    @pytest.mark.parametrize(
        "text",
        [
            "aa:bb:cc:dd:ee",
            "not-a-mac",
            "GG:HH:II:JJ:KK:LL",
        ],
    )
    def test_invalid_mac(self, text: str) -> None:
        match = self.pattern.search(text)
        if match:
            assert match.group(0) != text


class TestSubnetPattern:
    pattern = NETWORK_PATTERNS[EntityType.SUBNET]

    @pytest.mark.parametrize(
        "subnet",
        [
            "10.0.0.0/8",
            "192.168.1.0/24",
            "172.16.0.0/16",
            "0.0.0.0/0",
            "10.1.1.0/32",
        ],
    )
    def test_valid_subnet(self, subnet: str) -> None:
        assert self.pattern.search(f"network {subnet}") is not None

    @pytest.mark.parametrize(
        "text",
        [
            "10.0.0.0/33",
            "10.0.0.0",
        ],
    )
    def test_invalid_subnet(self, text: str) -> None:
        match = self.pattern.search(text)
        if match:
            assert match.group(0) != text


class TestPortPattern:
    pattern = NETWORK_PATTERNS[EntityType.PORT]

    @pytest.mark.parametrize(
        "text,expected",
        [
            ("port 443", "port 443"),
            ("port 80", "port 80"),
            ("Port 8080", "Port 8080"),
            ("tcp/443", "tcp/443"),
            ("udp/53", "udp/53"),
            ("port=22", "port=22"),
        ],
    )
    def test_valid_port(self, text: str, expected: str) -> None:
        match = self.pattern.search(text)
        assert match is not None
        assert match.group(0) == expected


class TestInterfacePattern:
    pattern = NETWORK_PATTERNS[EntityType.INTERFACE_NAME]

    @pytest.mark.parametrize(
        "iface",
        [
            "GigabitEthernet0/0/1",
            "FastEthernet0/1",
            "Loopback0",
            "Tunnel100",
            "ge-0/0/0",
            "xe-0/0/1",
            "eth0",
            "ens192",
            "bond0",
            "Vlan100",
        ],
    )
    def test_valid_interface(self, iface: str) -> None:
        match = self.pattern.search(f"interface {iface}")
        assert match is not None, f"Failed to match: {iface}"
        assert match.group(0) == iface


class TestCVEPattern:
    pattern = SECURITY_PATTERNS[EntityType.CVE]

    @pytest.mark.parametrize(
        "cve",
        [
            "CVE-2024-12345",
            "CVE-2023-44487",
            "CVE-1999-0001",
            "CVE-2024-99999",
        ],
    )
    def test_valid_cve(self, cve: str) -> None:
        match = self.pattern.search(f"patched {cve} today")
        assert match is not None
        assert match.group(0) == cve

    @pytest.mark.parametrize(
        "text",
        [
            "CVE-1998-1234",
            "CVE-2024-123",
            "cve-2024-12345",
            "XCVE-2024-12345",
        ],
    )
    def test_invalid_cve(self, text: str) -> None:
        match = self.pattern.search(text)
        if match:
            assert match.group(0) != text


class TestMITREPatterns:
    technique_pattern = SECURITY_PATTERNS[EntityType.MITRE_TECHNIQUE]
    tactic_pattern = SECURITY_PATTERNS[EntityType.MITRE_TACTIC]

    @pytest.mark.parametrize(
        "tech",
        [
            "T1059",
            "T1059.001",
            "T1548.002",
            "T1000",
        ],
    )
    def test_valid_technique(self, tech: str) -> None:
        match = self.technique_pattern.search(f"observed {tech}")
        assert match is not None
        assert match.group(0) == tech

    @pytest.mark.parametrize(
        "tactic",
        [
            "TA0001",
            "TA0043",
        ],
    )
    def test_valid_tactic(self, tactic: str) -> None:
        match = self.tactic_pattern.search(f"tactic {tactic}")
        assert match is not None
        assert match.group(0) == tactic


class TestASNPattern:
    pattern = SECURITY_PATTERNS[EntityType.ASN]

    @pytest.mark.parametrize(
        "asn",
        [
            "AS65000",
            "AS1",
            "AS64512",
        ],
    )
    def test_valid_asn(self, asn: str) -> None:
        match = self.pattern.search(f"peer {asn}")
        assert match is not None
        assert match.group(0) == asn


class TestFQDNPattern:
    pattern = IDENTITY_PATTERNS[EntityType.FQDN]

    @pytest.mark.parametrize(
        "fqdn",
        [
            "fw-core-01.example.com",
            "web.internal.corp",
            "monitoring.example.net",
        ],
    )
    def test_valid_fqdn(self, fqdn: str) -> None:
        match = self.pattern.search(f"host {fqdn} is")
        assert match is not None
        assert match.group(0) == fqdn


class TestURLPattern:
    pattern = IDENTITY_PATTERNS[EntityType.URL]

    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.example.com/callback",
            "http://10.0.0.1:8080/api",
            "https://monitoring.example.net/status?node=web01",
        ],
    )
    def test_valid_url(self, url: str) -> None:
        match = self.pattern.search(f"visited {url} today")
        assert match is not None
        assert match.group(0) == url


class TestEmailPattern:
    pattern = IDENTITY_PATTERNS[EntityType.EMAIL]

    @pytest.mark.parametrize(
        "email",
        [
            "admin@example.com",
            "soc-team@example.com",
            "user.name+tag@domain.org",
        ],
    )
    def test_valid_email(self, email: str) -> None:
        match = self.pattern.search(f"contact {email} for")
        assert match is not None
        assert match.group(0) == email


class TestBGPCommunityPattern:
    pattern = IDENTITY_PATTERNS[EntityType.BGP_COMMUNITY]

    @pytest.mark.parametrize(
        "community",
        [
            "65000:100",
            "64512:200",
            "0:0",
        ],
    )
    def test_valid_community(self, community: str) -> None:
        match = self.pattern.search(f"community {community}")
        assert match is not None
        assert match.group(0) == community
