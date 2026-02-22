"""Tests for EntityNormalizer."""

from __future__ import annotations

import pytest

from netner.entities import Entity, EntityType
from netner.normalizer import EntityNormalizer


@pytest.fixture
def normalizer() -> EntityNormalizer:
    return EntityNormalizer()


class TestIPv4Normalization:
    def test_removes_leading_zeros(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="010.001.001.001", entity_type=EntityType.IPV4, start=0, end=15)
        result = normalizer.normalize(e)
        assert result.normalized == "10.1.1.1"

    def test_already_normal(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="192.168.1.1", entity_type=EntityType.IPV4, start=0, end=11)
        result = normalizer.normalize(e)
        # No change, so normalized should remain empty
        assert result.normalized == ""
        assert result.text == "192.168.1.1"


class TestIPv6Normalization:
    def test_expands_compressed(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="2001:db8::1", entity_type=EntityType.IPV6, start=0, end=11)
        result = normalizer.normalize(e)
        assert result.normalized == "2001:0db8:0000:0000:0000:0000:0000:0001"

    def test_already_expanded(self, normalizer: EntityNormalizer) -> None:
        full = "2001:0db8:0000:0000:0000:0000:0000:0001"
        e = Entity(text=full, entity_type=EntityType.IPV6, start=0, end=len(full))
        result = normalizer.normalize(e)
        assert result.normalized == "" or result.normalized == full

    def test_loopback(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="::1", entity_type=EntityType.IPV6, start=0, end=3)
        result = normalizer.normalize(e)
        assert result.normalized == "0000:0000:0000:0000:0000:0000:0000:0001"


class TestMACNormalization:
    def test_uppercase_to_lowercase_colon(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="AA:BB:CC:DD:EE:FF", entity_type=EntityType.MAC_ADDRESS, start=0, end=17)
        result = normalizer.normalize(e)
        assert result.normalized == "aa:bb:cc:dd:ee:ff"

    def test_hyphen_separated(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="00-1A-2B-3C-4D-5E", entity_type=EntityType.MAC_ADDRESS, start=0, end=17)
        result = normalizer.normalize(e)
        assert result.normalized == "00:1a:2b:3c:4d:5e"

    def test_cisco_dot_format(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="001A.2B3C.4D5E", entity_type=EntityType.MAC_ADDRESS, start=0, end=14)
        result = normalizer.normalize(e)
        assert result.normalized == "00:1a:2b:3c:4d:5e"

    def test_already_normal(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="aa:bb:cc:dd:ee:ff", entity_type=EntityType.MAC_ADDRESS, start=0, end=17)
        result = normalizer.normalize(e)
        assert result.normalized == ""


class TestCVENormalization:
    def test_uppercase(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="CVE-2024-12345", entity_type=EntityType.CVE, start=0, end=14)
        result = normalizer.normalize(e)
        # Already uppercase, no change
        assert result.normalized == ""

    def test_preserves_format(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="CVE-2024-12345", entity_type=EntityType.CVE, start=0, end=14)
        result = normalizer.normalize(e)
        assert result.text == "CVE-2024-12345"


class TestSubnetNormalization:
    def test_normalizes_subnet(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="010.000.000.000/8", entity_type=EntityType.SUBNET, start=0, end=17)
        result = normalizer.normalize(e)
        assert result.normalized == "10.0.0.0/8"

    def test_host_bits_cleared(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="192.168.1.100/24", entity_type=EntityType.SUBNET, start=0, end=16)
        result = normalizer.normalize(e)
        assert result.normalized == "192.168.1.0/24"


class TestNormalizeAll:
    def test_normalize_list(self, normalizer: EntityNormalizer) -> None:
        entities = [
            Entity(text="AA:BB:CC:DD:EE:FF", entity_type=EntityType.MAC_ADDRESS, start=0, end=17),
            Entity(text="2001:db8::1", entity_type=EntityType.IPV6, start=20, end=31),
        ]
        results = normalizer.normalize_all(entities)
        assert len(results) == 2
        assert results[0].normalized == "aa:bb:cc:dd:ee:ff"
        assert results[1].normalized == "2001:0db8:0000:0000:0000:0000:0000:0001"

    def test_no_normalization_for_unknown_types(self, normalizer: EntityNormalizer) -> None:
        e = Entity(text="AS65000", entity_type=EntityType.ASN, start=0, end=7)
        result = normalizer.normalize(e)
        assert result.normalized == ""
        assert result.text == "AS65000"
