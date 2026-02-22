"""Shared fixtures for netner tests."""

from __future__ import annotations

import pytest

from netner.extractor import EntityExtractor


@pytest.fixture
def extractor() -> EntityExtractor:
    """Default extractor with all entity types enabled."""
    return EntityExtractor()


@pytest.fixture
def extractor_no_normalize() -> EntityExtractor:
    """Extractor with normalization disabled."""
    return EntityExtractor(normalize=False)


@pytest.fixture
def security_log() -> str:
    """Realistic security log snippet."""
    return (
        "2026-02-22 14:32:01 ALERT: The attacker at 192.168.1.100 exploited "
        "CVE-2024-12345 targeting port 443 on host fw-core-01.example.com. "
        "Source MAC aa:bb:cc:dd:ee:ff was observed on interface GigabitEthernet0/0/1. "
        "MITRE technique T1059.001 (PowerShell) was used for initial access."
    )


@pytest.fixture
def bgp_log() -> str:
    """BGP routing log snippet."""
    return (
        "BGP peer AS65000 on interface GigabitEthernet0/0/1 reported prefix "
        "10.0.0.0/8 via community 65000:100. Neighbor 172.16.0.1 established "
        "on port 179. Route received from AS64512 with community 64512:200."
    )


@pytest.fixture
def incident_report() -> str:
    """Security incident report text."""
    return (
        "Incident Report IR-2026-0042\n"
        "MITRE technique T1059.001 observed from source 2001:db8::1 "
        "MAC aa:bb:cc:dd:ee:ff targeting subnet 10.0.0.0/24. "
        "The C2 server at https://evil.example.com/callback was contacted "
        "by the compromised host web-srv-01.internal.corp. "
        "Alert sent to soc-team@example.com. "
        "Related CVE-2023-44487 (HTTP/2 Rapid Reset). "
        "Tactic TA0001 (Initial Access) confirmed. "
        "Lateral movement via interface eth0 on the jumpbox."
    )


@pytest.fixture
def network_doc() -> str:
    """Network documentation snippet."""
    return (
        "Core router configuration:\n"
        "  interface GigabitEthernet0/0/0\n"
        "    ip address 10.1.1.1 255.255.255.0\n"
        "  interface Loopback0\n"
        "    ip address 192.168.255.1 255.255.255.255\n"
        "  router bgp 65001\n"
        "    neighbor 10.1.1.2 remote-as 65002\n"
        "    network 172.16.0.0/16\n"
        "  interface ge-0/0/0\n"
        "    description Uplink to AS65100\n"
    )


@pytest.fixture
def mixed_entities_text() -> str:
    """Text with many different entity types."""
    return (
        "Server web01 at 10.0.0.50 (MAC 00:1A:2B:3C:4D:5E) runs on port 8080. "
        "CVE-2024-99999 affects the service. Contact admin@example.com. "
        "Juniper interface xe-0/0/1 connects to AS64496. "
        "IPv6 address 2001:0db8:0000:0000:0000:0000:0000:0001 is also bound. "
        "URL: https://monitoring.example.net/status?node=web01"
    )
