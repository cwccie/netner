"""EntityExtractor — the main extraction engine for netner."""

from __future__ import annotations

import logging
import re

from netner.entities import Entity, EntityType
from netner.normalizer import EntityNormalizer
from netner.patterns import ALL_PATTERNS
from netner.patterns.identity import VALID_TLDS

logger = logging.getLogger(__name__)

# Extraction priority: more specific types first to handle overlaps.
# SUBNET before IPV4 (subnet contains IPv4), URL/EMAIL before FQDN, etc.
_EXTRACTION_ORDER: list[EntityType] = [
    EntityType.URL,
    EntityType.EMAIL,
    EntityType.SUBNET,
    EntityType.IPV4,
    EntityType.IPV6,
    EntityType.MAC_ADDRESS,
    EntityType.CVE,
    EntityType.MITRE_TECHNIQUE,
    EntityType.MITRE_TACTIC,
    EntityType.ASN,
    EntityType.INTERFACE_NAME,
    EntityType.PORT,
    EntityType.FQDN,
    EntityType.BGP_COMMUNITY,
    EntityType.HOSTNAME,
]


class EntityExtractor:
    """Extract named entities from network and security text.

    Uses regex-based pattern matching with configurable entity types,
    overlap resolution (longest match wins), and optional normalization.

    Args:
        enabled_types: Set of EntityType to extract. None means all types.
        normalize: Whether to normalize extracted entities.
        confidence_threshold: Minimum confidence to include (default 0.0).

    Example::

        extractor = EntityExtractor()
        entities = extractor.extract("Attack from 192.168.1.100 on port 443")
        for e in entities:
            print(f"{e.entity_type.value}: {e.text}")
    """

    def __init__(
        self,
        enabled_types: set[EntityType] | None = None,
        normalize: bool = True,
        confidence_threshold: float = 0.0,
    ) -> None:
        self.enabled_types: set[EntityType] = enabled_types or set(EntityType)
        self.normalize = normalize
        self.confidence_threshold = confidence_threshold
        self._normalizer = EntityNormalizer()
        self._patterns: dict[EntityType, re.Pattern[str]] = {
            etype: pattern for etype, pattern in ALL_PATTERNS.items() if etype in self.enabled_types
        }

    def extract(self, text: str) -> list[Entity]:
        """Extract all recognized entities from text.

        Args:
            text: Input text to scan for entities.

        Returns:
            Sorted list of Entity objects with overlaps resolved.
        """
        if not text:
            return []

        raw_entities: list[Entity] = []

        for entity_type in _EXTRACTION_ORDER:
            if entity_type not in self._patterns:
                continue
            pattern = self._patterns[entity_type]
            for match in pattern.finditer(text):
                matched_text = match.group(0)
                start = match.start()
                end = match.end()

                # Post-match validation
                confidence = self._validate_match(matched_text, entity_type, text, start, end)
                if confidence is None:
                    continue
                if confidence < self.confidence_threshold:
                    continue

                entity = Entity(
                    text=matched_text,
                    entity_type=entity_type,
                    start=start,
                    end=end,
                    confidence=confidence,
                )
                raw_entities.append(entity)

        # Resolve overlaps: longest match wins, earlier start wins on tie
        resolved = self._resolve_overlaps(raw_entities)

        # Normalize if requested
        if self.normalize:
            resolved = self._normalizer.normalize_all(resolved)

        return sorted(resolved)

    def extract_type(self, text: str, entity_type: EntityType) -> list[Entity]:
        """Extract only entities of a specific type.

        Args:
            text: Input text to scan.
            entity_type: The EntityType to extract.

        Returns:
            Sorted list of Entity objects of the specified type.
        """
        if entity_type not in self._patterns:
            logger.warning("Entity type %s is not enabled in this extractor", entity_type)
            return []

        if not text:
            return []

        entities: list[Entity] = []
        pattern = self._patterns[entity_type]

        for match in pattern.finditer(text):
            matched_text = match.group(0)
            start = match.start()
            end = match.end()

            confidence = self._validate_match(matched_text, entity_type, text, start, end)
            if confidence is None:
                continue
            if confidence < self.confidence_threshold:
                continue

            entity = Entity(
                text=matched_text,
                entity_type=entity_type,
                start=start,
                end=end,
                confidence=confidence,
            )
            entities.append(entity)

        if self.normalize:
            entities = self._normalizer.normalize_all(entities)

        return sorted(entities)

    def _validate_match(
        self,
        text: str,
        entity_type: EntityType,
        source: str,
        start: int,
        end: int,
    ) -> float | None:
        """Post-match validation. Returns confidence or None to reject.

        Args:
            text: The matched text.
            entity_type: The entity type.
            source: The full source text.
            start: Match start offset.
            end: Match end offset.

        Returns:
            Confidence score (0.0–1.0) or None to reject the match.
        """
        if entity_type == EntityType.FQDN:
            return self._validate_fqdn(text)
        if entity_type == EntityType.HOSTNAME:
            return self._validate_hostname(text, source, start, end)
        if entity_type == EntityType.PORT:
            return self._validate_port(text)
        if entity_type == EntityType.BGP_COMMUNITY:
            return self._validate_bgp_community(text, source, start, end)
        if entity_type == EntityType.IPV4:
            return self._validate_ipv4(text)
        if entity_type == EntityType.IPV6:
            return self._validate_ipv6(text)
        return 1.0

    @staticmethod
    def _validate_fqdn(text: str) -> float | None:
        """Validate FQDN has a known TLD."""
        parts = text.lower().split(".")
        if len(parts) < 2:
            return None
        tld = parts[-1]
        if tld in VALID_TLDS:
            return 1.0
        # Unknown TLD — lower confidence but still accept
        if len(tld) >= 2 and tld.isalpha():
            return 0.6
        return None

    @staticmethod
    def _validate_hostname(text: str, source: str, start: int, end: int) -> float | None:
        """Validate hostname: reject common English words and short matches."""
        # Must be at least 3 chars
        if len(text) < 3:
            return None
        # Reject if it looks like a common word (no digit or hyphen)
        if text.isalpha():
            return None
        # Higher confidence if it matches network naming patterns
        hostname_prefixes = (
            r"^(?:fw|rt|sw|ap|srv|db|web|app|vpn|dns|ntp|log|mgmt|core|edge|dist|acc)"
        )
        if re.match(hostname_prefixes, text, re.IGNORECASE):
            return 0.9
        return 0.7

    @staticmethod
    def _validate_port(text: str) -> float | None:
        """Validate port number is in valid range (1-65535)."""
        # Extract the numeric part
        port_match = re.search(r"\d+", text)
        if port_match is None:
            return None
        port_num = int(port_match.group(0))
        if 1 <= port_num <= 65535:
            return 1.0 if port_num <= 1023 else 0.9
        return None

    @staticmethod
    def _validate_bgp_community(text: str, source: str, start: int, end: int) -> float | None:
        """Validate BGP community: check for BGP context or plausible values."""
        parts = text.split(":")
        if len(parts) != 2:
            return None
        try:
            asn_part = int(parts[0])
            value_part = int(parts[1])
        except ValueError:
            return None
        if asn_part > 65535 or value_part > 65535:
            return None
        # Check for BGP context in surrounding text
        context_start = max(0, start - 80)
        context_end = min(len(source), end + 80)
        context = source[context_start:context_end].lower()
        bgp_keywords = ["bgp", "community", "route", "peer", "neighbor", "prefix", "as-path", "as "]
        if any(kw in context for kw in bgp_keywords):
            return 0.9
        # Without context, lower confidence (could be time, ratio, etc.)
        return 0.5

    @staticmethod
    def _validate_ipv4(text: str) -> float | None:
        """Validate IPv4 address octets."""
        parts = text.split(".")
        if len(parts) != 4:
            return None
        for part in parts:
            try:
                val = int(part)
                if val < 0 or val > 255:
                    return None
            except ValueError:
                return None
        return 1.0

    @staticmethod
    def _validate_ipv6(text: str) -> float | None:
        """Validate IPv6 address."""
        # Reject standalone "::" as it's rarely meaningful in text
        if text == "::":
            return 0.3
        try:
            import ipaddress

            ipaddress.IPv6Address(text)
            return 1.0
        except (ipaddress.AddressValueError, ValueError):
            return None

    @staticmethod
    def _resolve_overlaps(entities: list[Entity]) -> list[Entity]:
        """Resolve overlapping entities: longest match wins, then highest confidence.

        Args:
            entities: List of entities possibly with overlapping spans.

        Returns:
            List with overlaps removed.
        """
        if not entities:
            return []

        # Sort by start position, then by length (longest first), then by confidence
        sorted_entities = sorted(
            entities,
            key=lambda e: (e.start, -(e.end - e.start), -e.confidence),
        )

        resolved: list[Entity] = []
        for entity in sorted_entities:
            # Check if this entity overlaps with any already-accepted entity
            overlaps = False
            for accepted in resolved:
                if entity.overlaps(accepted):
                    overlaps = True
                    break
            if not overlaps:
                resolved.append(entity)

        return resolved
