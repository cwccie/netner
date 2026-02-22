"""Entity normalization: standardize extracted entity text to canonical forms."""

from __future__ import annotations

import ipaddress
import logging
import re

from netner.entities import Entity, EntityType

logger = logging.getLogger(__name__)


class EntityNormalizer:
    """Normalize extracted entities to canonical forms.

    - IPv4: remove leading zeros from octets
    - IPv6: expand to full form
    - MAC: lowercase colon-separated pairs
    - CVE: ensure consistent formatting
    """

    def normalize(self, entity: Entity) -> Entity:
        """Return a new Entity with normalized text.

        Args:
            entity: The entity to normalize.

        Returns:
            A new Entity with the normalized field populated.
        """
        normalizer = self._normalizers.get(entity.entity_type)
        if normalizer is None:
            return entity

        try:
            normalized_text = normalizer(entity.text)
        except (ValueError, TypeError) as exc:
            logger.debug("Normalization failed for %s: %s", entity.text, exc)
            return entity

        if normalized_text == entity.text:
            return entity

        return Entity(
            text=entity.text,
            entity_type=entity.entity_type,
            start=entity.start,
            end=entity.end,
            confidence=entity.confidence,
            normalized=normalized_text,
        )

    def normalize_all(self, entities: list[Entity]) -> list[Entity]:
        """Normalize a list of entities.

        Args:
            entities: List of entities to normalize.

        Returns:
            List of entities with normalized fields populated.
        """
        return [self.normalize(e) for e in entities]

    @staticmethod
    def _normalize_ipv4(text: str) -> str:
        """Remove leading zeros from IPv4 octets."""
        # Handle CIDR notation
        if "/" in text:
            addr, prefix = text.split("/", 1)
            parts = addr.split(".")
            normalized = ".".join(str(int(p)) for p in parts)
            return f"{normalized}/{prefix}"
        parts = text.split(".")
        return ".".join(str(int(p)) for p in parts)

    @staticmethod
    def _normalize_ipv6(text: str) -> str:
        """Expand IPv6 to full form."""
        try:
            addr = ipaddress.IPv6Address(text)
            return addr.exploded
        except ipaddress.AddressValueError:
            return text

    @staticmethod
    def _normalize_mac(text: str) -> str:
        """Normalize MAC to lowercase colon-separated pairs."""
        # Strip all separators
        cleaned = re.sub(r"[:\-.]", "", text.lower())
        if len(cleaned) != 12:
            return text
        return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))

    @staticmethod
    def _normalize_cve(text: str) -> str:
        """Normalize CVE format: CVE-YYYY-NNNNN."""
        # Already standardized by regex; just ensure uppercase
        return text.upper()

    @staticmethod
    def _normalize_subnet(text: str) -> str:
        """Normalize subnet: remove leading zeros from address, clear host bits."""
        try:
            # First handle potential leading zeros in octets
            addr_str, prefix = text.split("/", 1)
            parts = addr_str.split(".")
            clean_addr = ".".join(str(int(p)) for p in parts)
            network = ipaddress.IPv4Network(f"{clean_addr}/{prefix}", strict=False)
            return str(network)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            return text

    @property
    def _normalizers(self) -> dict[EntityType, callable]:
        return {
            EntityType.IPV4: self._normalize_ipv4,
            EntityType.IPV6: self._normalize_ipv6,
            EntityType.MAC_ADDRESS: self._normalize_mac,
            EntityType.CVE: self._normalize_cve,
            EntityType.SUBNET: self._normalize_subnet,
        }
