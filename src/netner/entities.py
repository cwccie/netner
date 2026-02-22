"""Entity dataclass and EntityType enum for netner."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class EntityType(enum.Enum):
    """Types of network and security entities recognized by netner."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    MAC_ADDRESS = "mac_address"
    HOSTNAME = "hostname"
    FQDN = "fqdn"
    CVE = "cve"
    ASN = "asn"
    MITRE_TECHNIQUE = "mitre_technique"
    MITRE_TACTIC = "mitre_tactic"
    PORT = "port"
    SUBNET = "subnet"
    URL = "url"
    EMAIL = "email"
    BGP_COMMUNITY = "bgp_community"
    INTERFACE_NAME = "interface_name"


@dataclass(frozen=True)
class Entity:
    """A recognized entity from network/security text.

    Attributes:
        text: The raw matched text.
        entity_type: The EntityType classification.
        start: Start character offset in the source text.
        end: End character offset in the source text.
        confidence: Extraction confidence score (0.0–1.0).
        normalized: Optional normalized form of the entity text.
    """

    text: str
    entity_type: EntityType
    start: int
    end: int
    confidence: float = 1.0
    normalized: str = field(default="")

    def __post_init__(self) -> None:
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"confidence must be between 0.0 and 1.0, got {self.confidence}")
        if self.start < 0:
            raise ValueError(f"start must be non-negative, got {self.start}")
        if self.end < self.start:
            raise ValueError(f"end ({self.end}) must be >= start ({self.start})")

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Entity):
            return NotImplemented
        return (self.start, -self.end, self.entity_type.value) < (
            other.start,
            -other.end,
            other.entity_type.value,
        )

    def to_dict(self) -> dict[str, object]:
        """Serialize entity to a dictionary."""
        result: dict[str, object] = {
            "text": self.text,
            "entity_type": self.entity_type.value,
            "start": self.start,
            "end": self.end,
            "confidence": self.confidence,
        }
        if self.normalized:
            result["normalized"] = self.normalized
        return result

    @property
    def span(self) -> tuple[int, int]:
        """Return the (start, end) character span."""
        return (self.start, self.end)

    def overlaps(self, other: Entity) -> bool:
        """Check if this entity's span overlaps with another."""
        return self.start < other.end and other.start < self.end
