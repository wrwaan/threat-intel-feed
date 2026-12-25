# Automated Threat Intelligence & IOC Feed Platform

A continuously refreshed, static-published threat-intelligence pipeline that turns
multiple public (and authenticated) feeds into **prioritized, machine-readable
indicators** — and serves them as a GitHub Pages dashboard, JSON/CSV/STIX 2.1
bundles, plain firewall/EDR lists, and a Pi-hole hosts blocklist.

**Live dashboard:** https://wrwaan.github.io/threat-intel-feed/
(enable GitHub Pages with `/docs` as the source once the repo is published.)

---

## Overview

Automated collection → enrichment → prioritization → export → publication.

```
CISA KEV ─┐
NVD ──────┤
FIRST EPSS┼──► Enricher ──► Normalizer ──► Prioritizer (0-100) ──► Exporter ──► Static Dashboard (GitHub Pages /docs)
Abuse.ch ─┤        │                │                              │
OTX ──────┤        └── 30-day TTL ──┘                              ├── JSON / CSV
Feodo ────┤                                                       ├── STIX 2.1 bundle
ThreatFox─┤                                                       ├── EDL / EDR plain lists
URLhaus ──┤                                                       └── Pi-hole hosts list
MalwareBazaar ┘        shared-CDN safelist (exact hostname only)
```

**Pipeline**

1. **Sources** — CISA KEV, NVD critical CVEs (60d), FIRST.org EPSS, Abuse.ch
   (Feodo Tracker, ThreatFox, URLhaus, MalwareBazaar), AlienVault OTX, Hybrid
   Analysis, plus local IOC text files.
2. **Enricher** — validates IPs/hashes/domains, normalizes timestamps to UTC,
   deduplicates by indicator (highest priority wins), prunes stale IPs/hashes/
   domains older than **30 days** (CVEs are never pruned), and maintains a
   first-seen cache so local imports keep their original timestamps.
3. **Prioritizer** — CVE scoring: **CISA KEV +45**, **known ransomware +20**,
   **CVSS ≥ 9.0 +20 / ≥ 7.0 +12**, **EPSS ≥ 0.5 +15 / ≥ 0.1 +10 / ≥ 0.02 +5**,
   capped at 100 → `CRITICAL` (≥65 or KEV+ransomware) / `HIGH` (≥40) / `MEDIUM`.
4. **Exporter** — writes JSON, CSV, STIX 2.1 (max 500 per category), plain EDL/EDR
   lists, and the Pi-hole hosts format.
5. **Publication** — `docs/` is the GitHub Pages root; feeds and dashboard are
   regenerated and committed on every run.

**IOCs are enriched with confidence tiers** (HIGH / MEDIUM / LOW) derived from the
source: trusted botnet feeds (Feodo) and confirmed samples are HIGH, community/
scanned indicators are MEDIUM/LOW. Shared CDNs and generic platforms
(`github.com`, `cloudflare.com`, `dropbox.com`, …) are **safelisted by exact
hostname only** — attacker-controlled subdomains (`*.workers.dev`,
`*.duckdns.org`, `*.github.io`) remain blockable.

---

## Threat Prioritization Methodology

| Factor | Rule | Points |
|---|---|---|
| CISA KEV | CVE listed in Known Exploited Vulnerabilities | +45 |
| Ransomware | KEV entry `knownRansomwareCampaignUse = known` | +20 |
| CVSS | ≥ 9.0 | +20 |
| CVSS | ≥ 7.0 | +12 |
| EPSS | ≥ 0.5 | +15 |
| EPSS | ≥ 0.1 | +10 |
| EPSS | ≥ 0.02 | +5 |

**Score** = min(100, sum). **Tiers:** `CRITICAL` ≥ 65 (or KEV + ransomware),
`HIGH` ≥ 40, else `MEDIUM`.

**IOC confidence (HIGH/MEDIUM/LOW)** is assigned per indicator by source and,
for ThreatFox/URLhaus/MalwareBazaar, by vendor confidence/flags in the record.

**Operational controls**

- **30-day TTL** pruning for IPs, hashes, and domains (UTC, parsed defensively —
  unparseable timestamps are kept so a bad value can never evict a real indicator).
- **Shared-CDN safelist** — exact-match exclusion; subdomains are not excluded.
- **No secrets in outputs** — API keys are read from environment variables at
  runtime and never written into feeds or the repository.

---

## Feed Endpoints

All endpoints are relative to the repo Pages root (`/threat-intel-feed/` in a
project site, or `/` for a user site). Local development: serve `docs/`.

| Endpoint | Format | Description |
|---|---|---|
| `/index.html` | HTML | Interactive dashboard (KPIs, filters, pagination, copy buttons) |
| `/feeds/summary.json` | JSON | Counts, priority summary, endpoint index, `updated_utc` |
| `/feeds/cves.json` | JSON | All CVEs with CVSS, EPSS, KEV/ransomware flags, priority score/tier |
| `/feeds/cves_top_priority.json` | JSON | Top 100 CVEs by priority score |
| `/feeds/ips.json` | JSON | IPs with confidence tier, source, reason, tags |
| `/feeds/hashes.json` | JSON | Hashes with type (SHA256/SHA1/MD5) and confidence tier |
| `/feeds/domains.json` | JSON | Domains with `pihole_excluded` flag and confidence tier |
| `/feeds/stix2.json` | STIX 2.1 | Bundle: identity + vulnerabilities + indicators (IPv4/IPv6/domain/hash) |
| `/feeds/cves.csv`, `ips.csv`, `hashes.csv`, `domains.csv` | CSV | Spreadsheet-friendly exports |
| `/feeds/ips_edl.txt` | Plain text | One IP per line — Palo Alto EDL, pfBlockerNG, CrowdSec, etc. |
| `/feeds/domains_plain.txt` | Plain text | One domain per line (Pi-hole-eligible only) |
| `/feeds/hashes_sha256.txt`, `hashes_md5.txt` | Plain text | One hash per line |
| `/pihole_blocklist.txt` | Pi-hole hosts | `0.0.0.0 <domain> # timestamp \| reason` |
| `/pihole_blocklist_excluded.txt` | Pi-hole hosts | Shared-platform domains excluded from the blocklist (audit trail) |
| `/critical_cves.txt`, `/ips.txt`, `/hashes.txt`, `/domains.txt` | Text | Human-readable, newest-first, pipe-delimited |

**Formats at a glance:** Dashboard · STIX 2.1 · JSON · CSV · EDL/EDR plain lists ·
Pi-hole hosts format.

---

## Quick Integration

### curl (JSON summary)
```bash
curl -s https://wrwaan.github.io/threat-intel-feed/feeds/summary.json | jq .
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
Use the plain domain list as a DNSBL feed, or import the hosts file directly:
```bash
curl -sL https://wrwaan.github.io/threat-intel-feed/pihole_blocklist.txt \
  | grep -v '^#' | awk '{print $2}' > pfblockerng_domains.txt
```
(Strip the trailing `# reason` comment; pfBlockerNG expects bare domains.)

### Pi-hole
```bash
# Option A: upload/replace the gravity adlist from the GitHub raw URL
#   https://raw.githubusercontent.com/wrwaan/threat-intel-feed/main/docs/pihole_blocklist.txt
# Option B: pull and refresh gravity on the Pi-hole host
curl -sL https://wrwaan.github.io/threat-intel-feed/pihole_blocklist.txt \
  -o /etc/pihole/custom.list && pihole -g
```
> `pihole_blocklist.txt` is in Pi-hole **hosts format** (`0.0.0.0 domain # comment`),
> which Pi-hole's `custom.list` accepts. If you use an adlist URL instead, prefer
> the `domains_plain.txt` variant to avoid comment parsing differences.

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
│   └── *.txt                # human-readable feeds + Pi-hole blocklists
└── scripts/
    ├── ioc_enrich_feeds.py  # collect, enrich, dedupe, prune, write feeds
    ├── ioc_export_feeds.py  # write JSON/CSV/STIX/EDL + summary.json
    └── publish_github.sh    # sync docs/, commit with UTC timestamp, push if origin exists
```

## Configuration

Scripts read `IOC_DIR` (default `./data`) and write to `$IOC_DIR/pihole`.
Set `IOC_UPDATE_SH` only if you want a local helper script parsed for API keys;
otherwise supply keys via environment variables:

```bash
export IOC_DIR=/var/lib/threat-intel-feed
export ABUSECH_AUTH_KEY='...'   # Abuse.ch (ThreatFox/URLhaus/MalwareBazaar)
export OTX_API_KEY='...'       # AlienVault OTX
python3 scripts/ioc_enrich_feeds.py
python3 scripts/ioc_export_feeds.py
```

`.env` / `.env.local` are git-ignored; use `.env.example` as the template.

## Security Notes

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

## Disclaimer

Aggregated indicators from third-party sources may be incomplete, delayed, or
incorrect. No warranty of accuracy or fitness is provided. Use for defensive
security and research only. See `LICENSE`.

## Author

Sandy — threat-intel automation & infrastructure. Issues and feed-format
suggestions welcome.
