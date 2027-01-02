# Automated Threat Intelligence & IOC Feed Platform

A continuously refreshed, static-published threat-intelligence pipeline that turns
multiple public (and authenticated) feeds into **prioritized, machine-readable
indicators** — and serves them as a GitHub Pages dashboard, JSON/CSV/STIX 2.1
bundles, plain firewall/EDR lists, and a generic domain blocklist.

**Live dashboard:** https://wrwaan.github.io/threat-intel-feed/
(enable GitHub Pages with `/docs` as the source once the repo is published.)

---

## Overview

Automated collection → enrichment → prioritization → export → publication.

```
CISA KEV ───────┐
VulnCheck KEV ─┤
NVD ────────────┤
GHSA ───────────┤
FIRST EPSS ─────┤
Abuse.ch ───────┤
OTX ────────────┤
Feodo ──────────┤
ThreatFox ──────┤
URLhaus ────────┤
MalwareBazaar ──┤
AbuseIPDB ──────┤
CrowdSec CTI ───┤
Maltiverse ─────┤
Hybrid Analysis ┤
Emerging Threats┤
CINS Army ──────┤
Blocklist.de ───┤
OpenPhish ──────┤
Phishing Army ──┤
DigitalSide ────┼──► Enricher ──► Normalizer ──► Prioritizer (0-100) ──► Exporter ──► Static Dashboard (GitHub Pages /docs)
                │                │                              │
                └── 30-day TTL ──┘                              ├── JSON / CSV
                                                                 ├── STIX 2.1 bundle
                                                                 ├── EDL / EDR plain lists
                                                                 └── Domain blocklist (domains_plain.txt)
              shared-CDN safelist (exact hostname only)
```

### Firewall / EDR plain list (EDL)
```bash
# Palo Alto Networks external dynamic list URL:
#   https://wrwaan.github.io/threat-intel-feed/feeds/ips_edl.txt
curl -sL https://wrwaan.github.io/threat-intel-feed/feeds/ips_edl.txt | head

# Refuse to block private/reserved space if your EDL pipeline filters it
grep -Ev '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' ips_edl.txt
```

### pfBlockerNG (pfSense/OPNsense) — DNSBL
Use the plain domain list as a DNSBL feed:
```bash
curl -sL https://wrwaan.github.io/threat-intel-feed/feeds/domains_plain.txt \
  > pfblockerng_domains.txt
```
(One bare domain per line — no trailing `# reason` comments to strip.)

### Generic DNS / Firewall Domain Blocklist
Use `/feeds/domains_plain.txt` as a generic DNS/firewall domain blocklist for
any ad-blocker, DNS filter, or firewall destination-rule tool (pivoted on a
generic blocklist URL rather than a specific product).
`/feeds/domains.json` additionally carries a per-domain exclusion flag and a
confidence tier — the flag marks CDN/shared hostnames that are safelisted from
blocking; the other public endpoints expose the plain list without that flag. The
exclusion metadata is machine-readable only and is not linked from this page or
from any other public endpoint.

### STIX 2.1
```bash
curl -sL https://wrwaan.github.io/threat-intel-feed/feeds/stix2.json \
  | jq '.objects | group_by(.type) | map({type: .[0].type, count: length})'
```

### Automated refresh (cron / scheduler)
```bash
# Example: run enrich + export daily, then publish (see scripts/publish_github.sh)
IOC_DIR=/var/lib/threat-intel-feed ./scripts/ioc_enrich_feeds.py
IOC_DIR=/var/lib/threat-intel-feed ./scripts/ioc_export_feeds.py
./scripts/publish_github.sh
```

---

## Repository Layout

```
.
├── .github/                 # (optional) CI workflows, if added
├── .env.example             # key template only (real .env is git-ignored)
├── .gitignore
├── LICENSE                  # MIT (2026) + data/feeds disclaimer
├── README.md
├── docs/                    # GitHub Pages root
│   ├── index.html           # dashboard
│   ├── .nojekyll
│   ├── feeds/               # JSON / CSV / STIX 2.1 / EDL lists
│   └── *.txt                # human-readable feeds + plain domain blocklist
└── scripts/
    ├── ioc_enrich_feeds.py  # collect, enrich, dedupe, prune, write feeds
    ├── ioc_export_feeds.py  # write JSON/CSV/STIX/EDL + summary.json (GHSA/VulnCheck/NVD sources, confidence tiers)
    ├── ioc_auth_sources.py # authenticated CTI feeds: VulnCheck KEV, NVD, AbuseIPDB, CrowdSec CTI, Maltiverse, Hybrid Analysis, Pulsedive
    ├── ioc_extra_sources.py # fetch + merge extra feeds: GHSA (2h cache), Emerging Threats, CINS Army, Blocklist.de, OpenPhish, Phishing Army, DigitalSide Threat-Intel
    └── publish_github.sh    # sync docs/, commit with UTC timestamp, push if origin exists
```

## Configuration

Scripts read `IOC_DIR` (default `./data`) and write their local feed/output directory to `$IOC_DIR/feed_out`.
Set `IOC_UPDATE_SH` only if you want a local helper script parsed for API keys;
otherwise supply keys via environment variables:

```bash
export IOC_DIR=/var/lib/threat-intel-feed
export ABUSECH_AUTH_KEY='...'   # Abuse.ch (ThreatFox/URLhaus/MalwareBazaar)
export OTX_API_KEY='...'       # AlienVault OTX
export VULNCHECK_API_KEY='...' # VulnCheck KEV
export NVD_API_KEY='...'       # NIST NVD (CVE enrichment / 2.0 API)
export CROWDSEC_API_KEY='...'  # CrowdSec CTI
export MALTIVERSE_API_KEY='...' # Maltiverse
export ABUSEIPDB_API_KEY='...' # AbuseIPDB
export HYBRID_API_KEY='...'    # Hybrid Analysis
export PULSEDIVE_API_KEY='...' # Pulsedive
python3 scripts/ioc_enrich_feeds.py
python3 scripts/ioc_export_feeds.py
```

`.env` / `.env.local` are git-ignored; use `.env.example` as the template.

## Sources

| Source | Auth | Notes |
| --- | --- | --- |
| CISA KEV | no | Known exploited vulnerabilities |
| VulnCheck KEV | `VULNCHECK_API_KEY` | Exploit/ransomware context |
| NVD | `NVD_API_KEY` | CVE records (API key for higher rate limits) |
| GHSA | no | GitHub Security Advisories (critical; 2-hour cached fallback) |
| FIRST EPSS | no | Exploit prediction scores |
| ThreatFox / URLhaus / MalwareBazaar | `ABUSECH_AUTH_KEY` | Abuse.ch feeds |
| Feodo Tracker | no | Active botnet C2 IP blocklist |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | Abuse confidence scores |
| CrowdSec CTI | `CROWDSEC_API_KEY` | CrowdSec community/behavior signals |
| Maltiverse | `MALTIVERSE_API_KEY` | Malicious infrastructure intelligence |
| Hybrid Analysis | `HYBRID_API_KEY` | Malware analysis verdicts |
| AlienVault OTX | `OTX_API_KEY` | OTX pulses |
| OpenPhish | no | Phishing URLs |
| Phishing Army | no | Verified active phishing domains |
| Emerging Threats | no | IDS/IPS ruleset indicators |
| CINS Army | no | Military/security threat IPs |
| Blocklist.de | no | Attack/inline blocklists |
| DigitalSide Threat-Intel | no | Threat-intel feeds (IPs, domains, hashes; capped at 1,500 each) |

## Threat Prioritization & Scoring

CVEs are scored 0–100 and tiered automatically. Every CVE record exposes
`priority_score`, `priority_tier` and the underlying evidence fields
(`cisa_kev`, `vulncheck_kev`, `known_ransomware`, `public_exploits`, `cvss`,
`epss`, `days_since_reported`).

### Active Exploitation (max +65)
| Condition | Points |
| --- | --- |
| CISA KEV or VulnCheck KEV | +40 |
| Known Ransomware | +15 |
| Public Exploits / VulnCheck XDB | +10 |

### Technical Severity / Impact (max +100)
| Condition | Points |
| --- | --- |
| CVSS >= 9.8 | +35 |
| CVSS 9.0–9.7 or `[GHSA/NVD CRITICAL]` | +30 |
| High-Impact KEV class (RCE / Auth Bypass / Command Injection / PrivEsc / Memory Corruption) | +25 |
| CVSS 7.0–8.9 | +20 |
| Baseline KEV | +15 |
| CVSS 4.0–6.9 | +10 |

### Exploit Probability (FIRST.org EPSS, newest 500 CVEs) (max +20)
| EPSS | Points |
| --- | --- |
| >= 50% | +20 |
| >= 20% | +15 |
| >= 5% | +10 |
| >= 1% | +5 |

### Recency Velocity (max +10)
| Age since reported | Points |
| --- | --- |
| <= 14 days | +10 |
| <= 45 days | +5 |

### Tiers
| Tier | Score |
| --- | --- |
| `CRITICAL` | >= 65 |
| `HIGH` | 40–64 |
| `MEDIUM` | < 40 |

The refined 0–100 breakdown is intentionally asymmetric: active exploitation
dominates (up to +65), technical severity and impact supplies up to +35 of the
ceiling, EPSS adds up to +20, and recency contributes up to +10. Note that
EPSS is only applied to the newest 500 CVEs, so the ceiling is reachable for
recent KEV/CVSS-critical records rather than being universal.


- **Strict secret scan** runs over the repo before release: no live API keys or
  credentials, no password material, no SSH tooling secrets, and no internal
  `private VPN/LAN IPs` addresses in tracked files. (Legitimate SHA-256 file hashes in the
  threat feeds are content indicators, not credentials.)
- The repo contains **public threat data only** — no hostnames, credentials, or
  infrastructure details of the collection host.
- Run the enricher in an isolated environment; it makes outbound HTTPS requests
  and writes only under `IOC_DIR`.
- Feeds are point-in-time snapshots. **Validate before enforcement** — expect
  false positives, and remember that blocking a shared CDN hostname can be harmful
  (the safelist exists for this reason).

### Refined 0–100 RBVM/SSVC scoring model

Active Exploitation: CISA KEV or VulnCheck KEV (+40), Known Ransomware (+15), Public Exploits / VulnCheck XDB (+10).
Technical Severity / Impact: CVSS >= 9.8 (+35), CVSS 9.0–9.7 or `[GHSA/NVD CRITICAL]` (+30), High-Impact KEV class (RCE / Auth Bypass / Command Injection / PrivEsc / Memory Corruption, +25), CVSS 7.0–8.9 (+20), Baseline KEV (+15), CVSS 4.0–6.9 (+10).
Exploit Probability (FIRST.org EPSS, newest 500 CVEs): >=50% (+20), >=20% (+15), >=5% (+10), >=1% (+5).
Recency Velocity: <=14 days (+10), <=45 days (+5).
Tiers: `CRITICAL` (>= 65), `HIGH` (40–64), `MEDIUM` (< 40).

### Full breakdown and tiers

| Component | Conditions & points |
| --- | --- |
| Active Exploitation | CISA KEV or VulnCheck KEV +40 · Known Ransomware +15 · Public Exploits / VulnCheck XDB +10 |
| Technical Severity / Impact | CVSS >= 9.8 +35 · CVSS 9.0–9.7 or `[GHSA/NVD CRITICAL]` +30 · High-Impact KEV class (RCE / Auth Bypass / Command Injection / PrivEsc / Memory Corruption) +25 · CVSS 7.0–8.9 +20 · Baseline KEV +15 · CVSS 4.0–6.9 +10 |
| Exploit Probability (FIRST.org EPSS, newest 500 CVEs) | >=50% +20 · >=20% +15 · >=5% +10 · >=1% +5 |
| Recency Velocity | <=14 days +10 · <=45 days +5 |

Tiers: `CRITICAL` (>= 65), `HIGH` (40–64), `MEDIUM` (< 40).

## Disclaimer

Aggregated indicators from third-party sources may be incomplete, delayed, or
incorrect. No warranty of accuracy or fitness is provided. Use for defensive
security and research only. See `LICENSE`.

## Author

Sandy — threat-intel automation & infrastructure. Issues and feed-format
suggestions welcome.

---

## End-to-End First-Party Detection Architecture

In addition to aggregating public and authenticated CTI feeds, this pipeline ingests first-party attacker telemetry from a hardened, network-isolated **Cowrie SSH/Telnet honeypot** (`scripts/ioc_cowrie_source.py`, 7-day TTL, CDN safelist, and own-IP allowlist).

```mermaid
flowchart LR
  A["Cowrie SSH/Telnet Honeypot"] -->|cowrie.json| B["ioc_cowrie_source.py (7d TTL)"]
  C["20+ Public & Auth CTI Feeds"] --> D["Enricher & Prioritizer"]
  B --> D
  D --> E["STIX 2.1 / JSON / CSV / EDL"]
  E --> F["GitHub Pages Dashboard"]
  E --> G["DNS Sinkhole Blocklist"]
  A -->|wazuh-agent| H["Wazuh SIEM Rules (100500-100506)"]
  G -->|DNS telemetry| H
  H -->|L8+ alerts, 24h dedup| I["SOC Telegram Alerting"]
```

- **First-party telemetry endpoint:** [`/feeds/cowrie_summary.json`](./docs/feeds/cowrie_summary.json) (aggregated counts, top usernames/commands, zero internal IPs).
- **Extractor:** `scripts/ioc_cowrie_source.py` (includes `--self-test` unit verification).
