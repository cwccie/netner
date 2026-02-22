# netner

**Named Entity Recognition for Network and Security Text**

`netner` extracts infrastructure entities — IP addresses, CVEs, hostnames, MITRE ATT&CK IDs, ASNs, MAC addresses, and more — from unstructured text like security logs, incident reports, and network documentation.

Lightweight and dependency-free (no spaCy, no transformers). Uses carefully crafted regex patterns with post-match validation and confidence scoring.

## Installation

```bash
pip install netner
```

Or from source:

```bash
git clone https://github.com/cwccie/netner.git
cd netner
pip install -e ".[dev]"
```

## Quick Start

```python
from netner import EntityExtractor

extractor = EntityExtractor()

text = (
    "The attacker at 192.168.1.100 exploited CVE-2024-12345 "
    "targeting port 443 on host fw-core-01.example.com"
)

for entity in extractor.extract(text):
    print(f"{entity.entity_type.value:>18}: {entity.text}")
```

Output:

```
              ipv4: 192.168.1.100
               cve: CVE-2024-12345
              port: port 443
              fqdn: fw-core-01.example.com
```

## Entity Types

| Entity Type | Description | Example |
|---|---|---|
| `IPV4` | IPv4 addresses | `192.168.1.1` |
| `IPV6` | IPv6 addresses (full and compressed) | `2001:db8::1` |
| `MAC_ADDRESS` | MAC addresses (colon, hyphen, dot formats) | `aa:bb:cc:dd:ee:ff` |
| `HOSTNAME` | Single-label hostnames | `fw-core-01` |
| `FQDN` | Fully qualified domain names | `web.example.com` |
| `CVE` | CVE identifiers | `CVE-2024-12345` |
| `ASN` | Autonomous System Numbers | `AS65000` |
| `MITRE_TECHNIQUE` | MITRE ATT&CK technique IDs | `T1059.001` |
| `MITRE_TACTIC` | MITRE ATT&CK tactic IDs | `TA0001` |
| `PORT` | Network ports (with context) | `port 443`, `tcp/80` |
| `SUBNET` | CIDR subnet notation | `10.0.0.0/8` |
| `URL` | HTTP/HTTPS URLs | `https://example.com/path` |
| `EMAIL` | Email addresses | `admin@example.com` |
| `BGP_COMMUNITY` | BGP community strings | `65000:100` |
| `INTERFACE_NAME` | Network interface names | `GigabitEthernet0/0/1`, `eth0` |

## Features

### Extract Specific Types

```python
from netner import EntityExtractor, EntityType

extractor = EntityExtractor()
cves = extractor.extract_type(text, EntityType.CVE)
```

### Filter Enabled Types

```python
extractor = EntityExtractor(enabled_types={EntityType.IPV4, EntityType.CVE})
```

### Normalization

Entities are normalized by default:

- **IPv4**: Leading zeros removed (`010.001.001.001` → `10.1.1.1`)
- **IPv6**: Expanded to full form (`2001:db8::1` → `2001:0db8:...`)
- **MAC**: Lowercase colon-separated (`AA-BB-CC-DD-EE-FF` → `aa:bb:cc:dd:ee:ff`)
- **Subnet**: Host bits cleared (`192.168.1.100/24` → `192.168.1.0/24`)

```python
extractor = EntityExtractor(normalize=False)  # disable normalization
```

### Confidence Scoring

Each entity has a confidence score (0.0–1.0). Filter low-confidence matches:

```python
extractor = EntityExtractor(confidence_threshold=0.8)
```

### Overlap Resolution

When entities overlap (e.g., `10.0.0.0/8` contains an IPv4 address), the longest match wins. Subnets take priority over standalone IPs. URLs take priority over FQDNs.

## CLI

```bash
# Extract from text
netner extract "Attack from 192.168.1.100 on port 443"

# Extract from file
netner extract -f /var/log/security.log

# Filter by type
netner extract --type cve "CVE-2024-12345 found"

# Pretty-print
netner extract --pretty "10.0.0.1 AS65000"

# Pipe from stdin
cat incident-report.txt | netner extract
```

## Development

```bash
git clone https://github.com/cwccie/netner.git
cd netner
pip install -e ".[dev]"

# Run tests
pytest --cov=netner

# Lint
ruff check src/ tests/
```

## License

MIT License — Copyright (c) 2026 Corey Wade
