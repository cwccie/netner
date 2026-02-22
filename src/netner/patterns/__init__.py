"""Regex pattern modules for network and security entity extraction."""

from __future__ import annotations

from netner.patterns.identity import IDENTITY_PATTERNS
from netner.patterns.network import NETWORK_PATTERNS
from netner.patterns.security import SECURITY_PATTERNS

ALL_PATTERNS: dict = {**NETWORK_PATTERNS, **SECURITY_PATTERNS, **IDENTITY_PATTERNS}

__all__ = [
    "ALL_PATTERNS",
    "IDENTITY_PATTERNS",
    "NETWORK_PATTERNS",
    "SECURITY_PATTERNS",
]
