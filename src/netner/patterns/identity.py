"""Regex patterns for identity-related entities: HOSTNAME, FQDN, URL, EMAIL, BGP_COMMUNITY."""

from __future__ import annotations

import re

from netner.entities import EntityType

# Known TLDs for FQDN validation (common ones — extensible)
VALID_TLDS = {
    "com",
    "net",
    "org",
    "edu",
    "gov",
    "mil",
    "int",
    "io",
    "co",
    "us",
    "uk",
    "de",
    "fr",
    "jp",
    "cn",
    "au",
    "ca",
    "br",
    "info",
    "biz",
    "name",
    "pro",
    "aero",
    "coop",
    "museum",
    "cloud",
    "dev",
    "app",
    "tech",
    "ai",
    "security",
    "network",
    "example",
    "test",
    "local",
    "internal",
    "corp",
    "lan",
}

# URL: http(s)://... with path, query, fragment
_URL_PATTERN = (
    r"(?<!\w)"
    r"https?://"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)*"
    r"(?::\d{1,5})?"
    r"(?:/[^\s\])<>\"']*)?"
    r"(?<![.,;:!?)])"
)

# Email: standard email pattern
_EMAIL_PATTERN = (
    r"(?<!\w)"
    r"[a-zA-Z0-9._%+\-]+@"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)*"
    r"\.[a-zA-Z]{2,}"
    r"(?!\w)"
)

# FQDN: hostname with at least one dot and valid TLD
# Must have 2+ labels, each label alphanumeric with hyphens
# Allow trailing sentence-ending period (not part of FQDN)
_FQDN_PATTERN = (
    r"(?<![.\w@/])"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?){1,}"
    r"\.[a-zA-Z]{2,}"
    r"(?![\w])"  # Don't match if followed by a word char, but allow period/punctuation
)

# Hostname: single-label name (no dots), must contain a letter + digit or hyphen
# Matches patterns like: fw-core-01, web01, router1, sw-access-3
_HOSTNAME_PATTERN = (
    r"(?<![.\w@/])"
    r"(?:"
    r"[a-zA-Z][a-zA-Z0-9]*[-][a-zA-Z0-9\-]*[a-zA-Z0-9]"  # letter...hyphen...
    r"|[a-zA-Z]{2,}[0-9]+[a-zA-Z0-9\-]*"  # letters + digits (web01, router1)
    r")"
    r"(?![.\w@/])"
)

# BGP Community: NN:NN (two groups of digits separated by colon)
# Must be preceded by "community" context or be in a BGP context
_BGP_COMMUNITY_PATTERN = (
    r"(?<!\w)"
    r"\d{1,5}:\d{1,5}"
    r"(?!\w)"
)

IDENTITY_PATTERNS: dict[EntityType, re.Pattern[str]] = {
    EntityType.URL: re.compile(_URL_PATTERN),
    EntityType.EMAIL: re.compile(_EMAIL_PATTERN),
    EntityType.FQDN: re.compile(_FQDN_PATTERN),
    EntityType.HOSTNAME: re.compile(_HOSTNAME_PATTERN),
    EntityType.BGP_COMMUNITY: re.compile(_BGP_COMMUNITY_PATTERN),
}
