"""Tests for EntityExtractor — full extraction from realistic text."""

from __future__ import annotations

from netner.entities import EntityType
from netner.extractor import EntityExtractor


class TestExtractorBasic:
    """Basic extraction tests."""

    def test_empty_text(self, extractor: EntityExtractor) -> None:
        assert extractor.extract("") == []

    def test_no_entities(self, extractor: EntityExtractor) -> None:
        assert extractor.extract("This is plain English text with nothing special.") == []

    def test_single_ipv4(self, extractor: EntityExtractor) -> None:
        entities = extractor.extract("Server at 192.168.1.1 is down")
        ipv4s = [e for e in entities if e.entity_type == EntityType.IPV4]
        assert len(ipv4s) == 1
        assert ipv4s[0].text == "192.168.1.1"

    def test_multiple_ipv4(self, extractor: EntityExtractor) -> None:
        text = "Route from 10.0.0.1 to 10.0.0.2 via 172.16.0.1"
        entities = extractor.extract(text)
        ipv4s = [e for e in entities if e.entity_type == EntityType.IPV4]
        assert len(ipv4s) == 3

    def test_single_cve(self, extractor: EntityExtractor) -> None:
        entities = extractor.extract("Patched CVE-2024-12345 today")
        cves = [e for e in entities if e.entity_type == EntityType.CVE]
        assert len(cves) == 1
        assert cves[0].text == "CVE-2024-12345"


class TestExtractorSecurityLog:
    """Extraction from the security log fixture."""

    def test_extracts_ipv4(self, extractor: EntityExtractor, security_log: str) -> None:
        entities = extractor.extract(security_log)
        ipv4s = [e for e in entities if e.entity_type == EntityType.IPV4]
        texts = {e.text for e in ipv4s}
        assert "192.168.1.100" in texts

    def test_extracts_cve(self, extractor: EntityExtractor, security_log: str) -> None:
        entities = extractor.extract(security_log)
        cves = [e for e in entities if e.entity_type == EntityType.CVE]
        assert any(e.text == "CVE-2024-12345" for e in cves)

    def test_extracts_port(self, extractor: EntityExtractor, security_log: str) -> None:
        entities = extractor.extract(security_log)
        ports = [e for e in entities if e.entity_type == EntityType.PORT]
        assert len(ports) >= 1

    def test_extracts_fqdn(self, extractor: EntityExtractor, security_log: str) -> None:
        entities = extractor.extract(security_log)
        fqdns = [e for e in entities if e.entity_type == EntityType.FQDN]
        texts = {e.text for e in fqdns}
        assert "fw-core-01.example.com" in texts

    def test_extracts_mac(self, extractor: EntityExtractor, security_log: str) -> None:
        entities = extractor.extract(security_log)
        macs = [e for e in entities if e.entity_type == EntityType.MAC_ADDRESS]
        assert len(macs) == 1

    def test_extracts_interface(self, extractor: EntityExtractor, security_log: str) -> None:
        entities = extractor.extract(security_log)
        ifaces = [e for e in entities if e.entity_type == EntityType.INTERFACE_NAME]
        assert any("GigabitEthernet" in e.text for e in ifaces)

    def test_extracts_mitre_technique(self, extractor: EntityExtractor, security_log: str) -> None:
        entities = extractor.extract(security_log)
        techniques = [e for e in entities if e.entity_type == EntityType.MITRE_TECHNIQUE]
        assert any(e.text == "T1059.001" for e in techniques)


class TestExtractorBGPLog:
    """Extraction from the BGP log fixture."""

    def test_extracts_asn(self, extractor: EntityExtractor, bgp_log: str) -> None:
        entities = extractor.extract(bgp_log)
        asns = [e for e in entities if e.entity_type == EntityType.ASN]
        texts = {e.text for e in asns}
        assert "AS65000" in texts
        assert "AS64512" in texts

    def test_extracts_subnet(self, extractor: EntityExtractor, bgp_log: str) -> None:
        entities = extractor.extract(bgp_log)
        subnets = [e for e in entities if e.entity_type == EntityType.SUBNET]
        assert any(e.text == "10.0.0.0/8" for e in subnets)

    def test_extracts_bgp_community(self, extractor: EntityExtractor, bgp_log: str) -> None:
        entities = extractor.extract(bgp_log)
        communities = [e for e in entities if e.entity_type == EntityType.BGP_COMMUNITY]
        texts = {e.text for e in communities}
        assert "65000:100" in texts

    def test_extracts_port_179(self, extractor: EntityExtractor, bgp_log: str) -> None:
        entities = extractor.extract(bgp_log)
        ports = [e for e in entities if e.entity_type == EntityType.PORT]
        assert any("179" in e.text for e in ports)


class TestExtractorIncidentReport:
    """Extraction from the incident report fixture."""

    def test_extracts_ipv6(self, extractor: EntityExtractor, incident_report: str) -> None:
        entities = extractor.extract(incident_report)
        ipv6s = [e for e in entities if e.entity_type == EntityType.IPV6]
        assert any("2001:db8::1" in e.text for e in ipv6s)

    def test_extracts_url(self, extractor: EntityExtractor, incident_report: str) -> None:
        entities = extractor.extract(incident_report)
        urls = [e for e in entities if e.entity_type == EntityType.URL]
        assert any("evil.example.com" in e.text for e in urls)

    def test_extracts_email(self, extractor: EntityExtractor, incident_report: str) -> None:
        entities = extractor.extract(incident_report)
        emails = [e for e in entities if e.entity_type == EntityType.EMAIL]
        assert any(e.text == "soc-team@example.com" for e in emails)

    def test_extracts_mitre_tactic(self, extractor: EntityExtractor, incident_report: str) -> None:
        entities = extractor.extract(incident_report)
        tactics = [e for e in entities if e.entity_type == EntityType.MITRE_TACTIC]
        assert any(e.text == "TA0001" for e in tactics)

    def test_extracts_subnet_from_report(
        self,
        extractor: EntityExtractor,
        incident_report: str,
    ) -> None:
        entities = extractor.extract(incident_report)
        subnets = [e for e in entities if e.entity_type == EntityType.SUBNET]
        assert any("10.0.0.0/24" in e.text for e in subnets)

    def test_extracts_eth0(self, extractor: EntityExtractor, incident_report: str) -> None:
        entities = extractor.extract(incident_report)
        ifaces = [e for e in entities if e.entity_type == EntityType.INTERFACE_NAME]
        assert any(e.text == "eth0" for e in ifaces)


class TestExtractorMixedEntities:
    """Extraction from text with many entity types."""

    def test_finds_all_types(self, extractor: EntityExtractor, mixed_entities_text: str) -> None:
        entities = extractor.extract(mixed_entities_text)
        types_found = {e.entity_type for e in entities}
        # Should find at least these types
        expected = {EntityType.IPV4, EntityType.MAC_ADDRESS, EntityType.CVE, EntityType.URL}
        assert expected.issubset(types_found), f"Missing types: {expected - types_found}"


class TestExtractType:
    """Tests for extract_type (single entity type)."""

    def test_extract_only_ipv4(self, extractor: EntityExtractor) -> None:
        text = "Host 192.168.1.1 has CVE-2024-12345 on port 443"
        entities = extractor.extract_type(text, EntityType.IPV4)
        assert all(e.entity_type == EntityType.IPV4 for e in entities)
        assert len(entities) == 1

    def test_extract_only_cve(self, extractor: EntityExtractor) -> None:
        text = "CVE-2024-12345 and CVE-2023-44487 found"
        entities = extractor.extract_type(text, EntityType.CVE)
        assert len(entities) == 2
        assert all(e.entity_type == EntityType.CVE for e in entities)

    def test_extract_type_not_present(self, extractor: EntityExtractor) -> None:
        entities = extractor.extract_type("No IPv6 here", EntityType.IPV6)
        assert entities == []


class TestExtractorConfig:
    """Tests for extractor configuration."""

    def test_enabled_types_filter(self) -> None:
        extractor = EntityExtractor(enabled_types={EntityType.IPV4, EntityType.CVE})
        entities = extractor.extract("192.168.1.1 CVE-2024-12345 AS65000")
        types = {e.entity_type for e in entities}
        assert EntityType.ASN not in types
        assert EntityType.IPV4 in types

    def test_confidence_threshold(self) -> None:
        extractor = EntityExtractor(confidence_threshold=0.8)
        # BGP community without BGP context has low confidence (0.5)
        entities = extractor.extract("value 100:200 in data")
        communities = [e for e in entities if e.entity_type == EntityType.BGP_COMMUNITY]
        assert len(communities) == 0

    def test_no_normalize(self, extractor_no_normalize: EntityExtractor) -> None:
        entities = extractor_no_normalize.extract("MAC AA:BB:CC:DD:EE:FF found")
        macs = [e for e in entities if e.entity_type == EntityType.MAC_ADDRESS]
        assert len(macs) == 1
        assert macs[0].normalized == ""


class TestOverlapResolution:
    """Tests for overlap resolution logic."""

    def test_subnet_wins_over_ipv4(self, extractor: EntityExtractor) -> None:
        """10.0.0.0/8 should be extracted as SUBNET, not IPV4 + something else."""
        entities = extractor.extract("network 10.0.0.0/8")
        # The IP portion should be consumed by SUBNET, not appear as a separate IPV4
        subnets = [e for e in entities if e.entity_type == EntityType.SUBNET]
        assert len(subnets) == 1
        assert subnets[0].text == "10.0.0.0/8"
        # The 10.0.0.0 should NOT appear as a standalone IPV4
        ipv4s = [e for e in entities if e.entity_type == EntityType.IPV4]
        for ip in ipv4s:
            assert ip.text != "10.0.0.0"

    def test_url_wins_over_fqdn(self, extractor: EntityExtractor) -> None:
        """URL should be extracted, FQDN within URL should not duplicate."""
        entities = extractor.extract("visit https://evil.example.com/path")
        urls = [e for e in entities if e.entity_type == EntityType.URL]
        assert len(urls) == 1
        # The FQDN inside the URL should be suppressed
        fqdns = [e for e in entities if e.entity_type == EntityType.FQDN]
        for f in fqdns:
            assert f.text != "evil.example.com"

    def test_entities_sorted_by_position(self, extractor: EntityExtractor) -> None:
        entities = extractor.extract("10.0.0.1 then 10.0.0.2 then 10.0.0.3")
        ipv4s = [e for e in entities if e.entity_type == EntityType.IPV4]
        positions = [e.start for e in ipv4s]
        assert positions == sorted(positions)
