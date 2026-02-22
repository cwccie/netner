"""Regex patterns for security-related entities: CVE, MITRE ATT&CK, ASN."""

from __future__ import annotations

import re

from netner.entities import EntityType

# CVE: CVE-YYYY-NNNNN (4+ digit sequence number, year 1999+)
# Year must be 1999 or 2000+
_CVE_PATTERN = r"(?<!\w)CVE-(?:1999|20\d{2})-\d{4,}(?!\w)"

# MITRE ATT&CK Technique: T followed by 4 digits, optionally .NNN sub-technique
_MITRE_TECHNIQUE_PATTERN = r"(?<!\w)T\d{4}(?:\.\d{3})?(?!\w)"

# MITRE ATT&CK Tactic: TA followed by 4 digits
_MITRE_TACTIC_PATTERN = r"(?<!\w)TA\d{4}(?!\w)"

# ASN: AS followed by digits (AS1 through AS4294967295)
_ASN_PATTERN = r"(?<!\w)AS\d+(?!\w)"

SECURITY_PATTERNS: dict[EntityType, re.Pattern[str]] = {
    EntityType.CVE: re.compile(_CVE_PATTERN),
    EntityType.MITRE_TECHNIQUE: re.compile(_MITRE_TECHNIQUE_PATTERN),
    EntityType.MITRE_TACTIC: re.compile(_MITRE_TACTIC_PATTERN),
    EntityType.ASN: re.compile(_ASN_PATTERN),
}
