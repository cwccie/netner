"""Tests for Entity dataclass and EntityType enum."""

from __future__ import annotations

import pytest

from netner.entities import Entity, EntityType


class TestEntityType:
    """Tests for the EntityType enum."""

    def test_all_entity_types_exist(self) -> None:
        expected = {
            "IPV4",
            "IPV6",
            "MAC_ADDRESS",
            "HOSTNAME",
            "FQDN",
            "CVE",
            "ASN",
            "MITRE_TECHNIQUE",
            "MITRE_TACTIC",
            "PORT",
            "SUBNET",
            "URL",
            "EMAIL",
            "BGP_COMMUNITY",
            "INTERFACE_NAME",
        }
        actual = {t.name for t in EntityType}
        assert actual == expected

    def test_entity_type_values_are_lowercase(self) -> None:
        for t in EntityType:
            assert t.value == t.name.lower()

    def test_entity_type_from_value(self) -> None:
        assert EntityType("ipv4") == EntityType.IPV4
        assert EntityType("cve") == EntityType.CVE


class TestEntity:
    """Tests for the Entity dataclass."""

    def test_basic_creation(self) -> None:
        e = Entity(text="192.168.1.1", entity_type=EntityType.IPV4, start=0, end=11)
        assert e.text == "192.168.1.1"
        assert e.entity_type == EntityType.IPV4
        assert e.start == 0
        assert e.end == 11
        assert e.confidence == 1.0
        assert e.normalized == ""

    def test_with_normalized(self) -> None:
        e = Entity(
            text="AA:BB:CC:DD:EE:FF",
            entity_type=EntityType.MAC_ADDRESS,
            start=10,
            end=27,
            normalized="aa:bb:cc:dd:ee:ff",
        )
        assert e.normalized == "aa:bb:cc:dd:ee:ff"

    def test_confidence_validation(self) -> None:
        with pytest.raises(ValueError, match="confidence"):
            Entity(text="x", entity_type=EntityType.IPV4, start=0, end=1, confidence=1.5)
        with pytest.raises(ValueError, match="confidence"):
            Entity(text="x", entity_type=EntityType.IPV4, start=0, end=1, confidence=-0.1)

    def test_start_validation(self) -> None:
        with pytest.raises(ValueError, match="start"):
            Entity(text="x", entity_type=EntityType.IPV4, start=-1, end=1)

    def test_end_validation(self) -> None:
        with pytest.raises(ValueError, match="end"):
            Entity(text="x", entity_type=EntityType.IPV4, start=5, end=3)

    def test_span_property(self) -> None:
        e = Entity(text="test", entity_type=EntityType.HOSTNAME, start=10, end=14)
        assert e.span == (10, 14)

    def test_overlaps_true(self) -> None:
        e1 = Entity(text="abc", entity_type=EntityType.IPV4, start=0, end=3)
        e2 = Entity(text="bcd", entity_type=EntityType.FQDN, start=1, end=4)
        assert e1.overlaps(e2)
        assert e2.overlaps(e1)

    def test_overlaps_false(self) -> None:
        e1 = Entity(text="abc", entity_type=EntityType.IPV4, start=0, end=3)
        e2 = Entity(text="def", entity_type=EntityType.FQDN, start=3, end=6)
        assert not e1.overlaps(e2)
        assert not e2.overlaps(e1)

    def test_overlaps_contained(self) -> None:
        e1 = Entity(text="abcde", entity_type=EntityType.URL, start=0, end=5)
        e2 = Entity(text="bcd", entity_type=EntityType.FQDN, start=1, end=4)
        assert e1.overlaps(e2)
        assert e2.overlaps(e1)

    def test_sorting(self) -> None:
        e1 = Entity(text="b", entity_type=EntityType.IPV4, start=5, end=6)
        e2 = Entity(text="a", entity_type=EntityType.CVE, start=0, end=1)
        e3 = Entity(text="c", entity_type=EntityType.ASN, start=10, end=11)
        result = sorted([e1, e2, e3])
        assert [e.start for e in result] == [0, 5, 10]

    def test_sorting_same_start_longer_first(self) -> None:
        e1 = Entity(text="ab", entity_type=EntityType.URL, start=0, end=2)
        e2 = Entity(text="abcd", entity_type=EntityType.URL, start=0, end=4)
        result = sorted([e1, e2])
        # Longer span (higher end) sorts first due to -self.end
        assert result[0].end == 4
        assert result[1].end == 2

    def test_to_dict(self) -> None:
        e = Entity(
            text="192.168.1.1",
            entity_type=EntityType.IPV4,
            start=0,
            end=11,
            confidence=0.95,
        )
        d = e.to_dict()
        assert d == {
            "text": "192.168.1.1",
            "entity_type": "ipv4",
            "start": 0,
            "end": 11,
            "confidence": 0.95,
        }

    def test_to_dict_with_normalized(self) -> None:
        e = Entity(
            text="AA:BB:CC:DD:EE:FF",
            entity_type=EntityType.MAC_ADDRESS,
            start=0,
            end=17,
            normalized="aa:bb:cc:dd:ee:ff",
        )
        d = e.to_dict()
        assert d["normalized"] == "aa:bb:cc:dd:ee:ff"

    def test_frozen(self) -> None:
        e = Entity(text="x", entity_type=EntityType.IPV4, start=0, end=1)
        with pytest.raises(AttributeError):
            e.text = "y"  # type: ignore[misc]

    def test_deduplication_via_set(self) -> None:
        e1 = Entity(text="192.168.1.1", entity_type=EntityType.IPV4, start=0, end=11)
        e2 = Entity(text="192.168.1.1", entity_type=EntityType.IPV4, start=0, end=11)
        # Frozen dataclasses with eq=True are hashable
        assert e1 == e2
        assert len({e1, e2}) == 1

    def test_deduplication_different_positions(self) -> None:
        e1 = Entity(text="192.168.1.1", entity_type=EntityType.IPV4, start=0, end=11)
        e2 = Entity(text="192.168.1.1", entity_type=EntityType.IPV4, start=20, end=31)
        assert e1 != e2
        assert len({e1, e2}) == 2
