#!/usr/bin/env python3
"""Enrich and sort IOC feeds on 10.8.0.5 (served on port 8085).

Outputs (all sorted NEWEST FIRST by reported UTC timestamp):
- critical_cves.txt    : REPORTED_TIME | CVE_ID | AFFECTED_SYSTEMS | CVE_TITLE
- ips.txt              : REPORTED_TIME | IP | MALICIOUS_REASON
- hashes.txt           : REPORTED_TIME | TYPE | HASH | MALICIOUS_REASON
- domains.txt          : REPORTED_TIME | DOMAIN | MALICIOUS_REASON
- pihole_blocklist.txt : 0.0.0.0 <domain> # REPORTED_TIME | MALICIOUS_REASON
"""

import ipaddress
import json
import os
import re
import tempfile
import unicodedata
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

IOC_DIR = Path("/root/.nanobot/workspace/ioc")
OUT_DIR = IOC_DIR / "pihole"
UPDATE_SH = Path("/root/.nanobot/workspace/scripts/ioc_update.sh")
CACHE_PATH = IOC_DIR / ".first_seen_cache.json"
TIMEOUT = 20
UA = "nanobot-ioc-feed/2.2"

# Major shared platforms / CDNs / generic hosting providers: excluded from the
# Pi-hole blocklist only (they remain in domains.txt). Exact hostname match ONLY:
# attacker-controlled subdomains (e.g. *.workers.dev, *.duckdns.org, *.github.io)
# are intentionally NOT excluded so they still get blocked.
PIHOLE_EXCLUDE_DOMAINS = {
    "accounts.google.com", "addons.mozilla.org", "ajax.googleapis.com", "aka.ms",
    "amazon.com", "android.clients.google.com", "api.github.com", "api.ipify.org",
    "api.steampowered.com", "api.telegram.org", "apple.com", "archive.org",
    "archive.ubuntu.com", "bit.ly", "bitbucket.org", "catbox.moe",
    "cdn.discordapp.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "challenges.cloudflare.com",
    "chromewebstore.googleapis.com", "clients2.google.com", "clients2.googleusercontent.com", "clientservices.googleapis.com",
    "cloudflare.com", "codeload.github.com", "componentupdater.brave.com", "crl.r2m01.amazontrust.com",
    "deb.debian.org", "discord.com", "discordapp.com", "dl.brave.com",
    "dl.dropboxusercontent.com", "dl.flathub.org", "docs.google.com", "download.pytorch.org",
    "drive.google.com", "dropbox.com", "en.wikipedia.org", "facebook.com",
    "files.catbox.moe", "files.pythonhosted.org", "firebasestorage.googleapis.com", "firestore.googleapis.com",
    "flathub.org", "fonts.googleapis.com", "fonts.gstatic.com", "ghcr.io",
    "gist.github.com", "gist.githubusercontent.com", "github.com", "gitlab.com",
    "go-updater.brave.com", "google.com", "googleapis.com", "gstatic.com",
    "hub.docker.com", "huggingface.co", "i.ytimg.com", "icanhazip.com",
    "ipinfo.io", "lh3.googleusercontent.com", "media.discordapp.net", "mediafire.com",
    "mega.nz", "microsoft.com", "mozilla.org", "mtalk.google.com",
    "npmjs.org", "objects.githubusercontent.com", "ollama.com", "onedrive.live.com",
    "packages.linuxmint.com", "pastebin.com", "play.google.com", "pypi.org",
    "raw.githubusercontent.com", "reddit.com", "registry-1.docker.io", "registry.npmjs.org",
    "release-assets.githubusercontent.com", "s3.amazonaws.com", "safebrowsingohttpgateway.googleapis.com", "security.ubuntu.com",
    "sites.google.com", "steamcommunity.com", "storage.googleapis.com", "store.steampowered.com",
    "stun.cloudflare.com", "stun.l.google.com", "stun1.l.google.com", "t.me",
    "telegram.org", "tinyurl.com", "twitter.com", "unpkg.com",
    "updates.bravesoftware.com", "wikipedia.org", "www.facebook.com", "www.reddit.com",
    "www.youtube.com", "x.com", "youtube.com", "yt3.googleusercontent.com",
}
EXCLUDE_TAG = "[shared platform, excluded from pihole]"

# Public feeds must be 100% shared-platform-clean (exact-match only).
try:
    from ioc_export_feeds import SHARED_CDN_SAFELIST  # noqa: E402
except Exception:  # pragma: no cover - fallback if run standalone
    SHARED_CDN_SAFELIST = {
        "accounts.google.com", "addons.mozilla.org", "ajax.googleapis.com", "aka.ms",
        "amazon.com", "android.clients.google.com", "api.github.com", "api.ipify.org",
        "api.steampowered.com", "api.telegram.org", "apple.com", "archive.org",
        "archive.ubuntu.com", "bit.ly", "bitbucket.org", "catbox.moe",
        "cdn.discordapp.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "challenges.cloudflare.com",
        "chromewebstore.googleapis.com", "clients2.google.com", "clients2.googleusercontent.com", "clientservices.googleapis.com",
        "cloudflare.com", "codeload.github.com", "componentupdater.brave.com", "crl.r2m01.amazontrust.com",
        "deb.debian.org", "discord.com", "discordapp.com", "dl.brave.com",
        "dl.dropboxusercontent.com", "dl.flathub.org", "docs.google.com", "download.pytorch.org",
        "drive.google.com", "dropbox.com", "en.wikipedia.org", "facebook.com",
        "files.catbox.moe", "files.pythonhosted.org", "firebasestorage.googleapis.com", "firestore.googleapis.com",
        "flathub.org", "fonts.googleapis.com", "fonts.gstatic.com", "ghcr.io",
        "gist.github.com", "gist.githubusercontent.com", "github.com", "gitlab.com",
        "go-updater.brave.com", "google.com", "googleapis.com", "gstatic.com",
        "hub.docker.com", "huggingface.co", "i.ytimg.com", "icanhazip.com",
        "ipinfo.io", "lh3.googleusercontent.com", "media.discordapp.net", "mediafire.com",
        "mega.nz", "microsoft.com", "mozilla.org", "mtalk.google.com",
        "npmjs.org", "objects.githubusercontent.com", "ollama.com", "onedrive.live.com",
        "packages.linuxmint.com", "pastebin.com", "play.google.com", "pypi.org",
        "raw.githubusercontent.com", "reddit.com", "registry-1.docker.io", "registry.npmjs.org",
        "release-assets.githubusercontent.com", "s3.amazonaws.com", "safebrowsingohttpgateway.googleapis.com", "security.ubuntu.com",
        "sites.google.com", "steamcommunity.com", "storage.googleapis.com", "store.steampowered.com",
        "stun.cloudflare.com", "stun.l.google.com", "stun1.l.google.com", "t.me",
        "telegram.org", "tinyurl.com", "twitter.com", "unpkg.com",
        "updates.bravesoftware.com", "wikipedia.org", "www.facebook.com", "www.reddit.com",
        "www.youtube.com", "x.com", "youtube.com", "yt3.googleusercontent.com",
    }

RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
RE_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")
RE_SHA1 = re.compile(r"\b[0-9a-fA-F]{40}\b")
RE_MD5 = re.compile(r"\b[0-9a-fA-F]{32}\b")
RE_DOMAIN = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
RE_TS = re.compile(r"(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?)")

SOURCE_REASONS = {
    "emerging threats": "Emerging Threats: Compromised host / known attacker or C2 IP",
    "alienvault otx": "AlienVault OTX: Indicator from active threat intelligence pulse",
    "urlhaus": "URLhaus: Active malware distribution / payload delivery host",
    "threatfox": "ThreatFox: Active malware C2 or payload delivery indicator",
    "feodo": "Feodo Tracker: Botnet Command & Control (C2) infrastructure",
    "malware bazaar": "MalwareBazaar: Confirmed malware sample hash",
    "malwarebazaar": "MalwareBazaar: Confirmed malware sample hash",
    "hybrid analysis": "Hybrid Analysis: Malicious sandbox-analyzed sample / IOC",
    "virustotal": "VirusTotal: Multi-engine malware detection indicator",
    "abuseipdb": "AbuseIPDB: High-confidence abusive / scanner / brute-force IP",
    "spamhaus": "Spamhaus XBL: Botnet / hijacked / exploit host IP",
    "pulsedive": "PulseDive: Flagged high-risk threat indicator",
    "shodan": "Shodan: Exposed / compromised threat infrastructure",
    "project honey pot": "Project Honey Pot: Malicious harvester / spam / attacker IP",
}


def load_keys() -> dict[str, str]:
    keys: dict[str, str] = {}
    if not UPDATE_SH.exists():
        return keys
    try:
        text = UPDATE_SH.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return keys

    env_vars: dict[str, str] = {}
    for m in re.finditer(r'^\s*(?:export\s+)?([A-Z0-9_]+)=["\']?([^"\'\s#]+)["\']?', text, re.M):
        env_vars[m.group(1)] = m.group(2)

    for k, v in env_vars.items():
        ku = k.upper()
        if any(t in ku for t in ("ABUSECH", "ABUSE_CH", "ABUSEKEY", "THREATFOX", "URLHAUS", "BAZAAR", "MALWAREBAZAAR")) and len(v) >= 16:
            keys.setdefault("abusech", v)
        if "OTX" in ku and len(v) >= 16:
            keys.setdefault("otx", v)

    m_hdr = re.search(r'Auth-Key:\s*\$\{?([A-Z0-9_]+)\}?', text, re.I)
    if m_hdr and m_hdr.group(1) in env_vars:
        keys["abusech"] = env_vars[m_hdr.group(1)]
    else:
        m_lit = re.search(r'Auth-Key:\s*([A-Za-z0-9_-]{16,})', text, re.I)
        if m_lit:
            keys["abusech"] = m_lit.group(1)

    m_otx = re.search(r'X-OTX-API-KEY:\s*\$\{?([A-Z0-9_]+)\}?', text, re.I)
    if m_otx and m_otx.group(1) in env_vars:
        keys["otx"] = env_vars[m_otx.group(1)]
    else:
        m_otx_lit = re.search(r'X-OTX-API-KEY:\s*([A-Za-z0-9_-]{16,})', text, re.I)
        if m_otx_lit:
            keys["otx"] = m_otx_lit.group(1)

    return keys


def http_json(
    url: str,
    headers: dict[str, str] | None = None,
    post_json: dict | None = None,
    post_form: dict | None = None,
    timeout: int = TIMEOUT,
) -> dict | list | None:
    hdrs = {"User-Agent": UA}
    if headers:
        hdrs.update(headers)
    data = None
    if post_json is not None:
        data = json.dumps(post_json).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif post_form is not None:
        data = urllib.parse.urlencode(post_form).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=data, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def norm_ts(raw: str | None, fallback: str = "") -> str:
    if raw:
        s = str(raw).strip()
        m = RE_TS.search(s)
        if m:
            val = m.group(1).replace("T", " ")
            if "WIB" in s.upper():
                try:
                    dt = datetime.strptime(val[:19], "%Y-%m-%d %H:%M:%S") - timedelta(hours=7)
                    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                except Exception:
                    pass
            if len(val) == 10:
                return f"{val} 00:00:00 UTC"
            if len(val) == 16:
                return f"{val}:00 UTC"
            return f"{val[:19]} UTC"
    return fallback or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def file_mtime_ts(path: Path) -> str:
    try:
        dt = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def ascii_safe(s: str) -> str:
    """Map non-ASCII to ASCII so text/plain output renders without charset issues.

    Uses NFKD decomposition so accented / special characters transliterate
    cleanly (e.g. "Yazılım" -> "Yazilim") before dropping any leftovers.
    """
    # Turkish dotted/dotless i and a few punctuation that NFKD does not split.
    s = s.replace("\u0131", "i")  # ı (dotless i)
    s = s.replace("\u0130", "I")  # İ (dotted capital I)
    s = s.replace("\u2014", "-")  # em dash
    s = s.replace("\u2013", "-")  # en dash
    s = s.replace("\u2019", "'")  # right single quote
    s = s.replace("\u2018", "'")  # left single quote
    s = s.replace("\u201c", '"')  # left double quote
    s = s.replace("\u201d", '"')  # right double quote
    s = unicodedata.normalize("NFKD", s)
    return (
        s.encode("ascii", "ignore")
        .decode("ascii")
        .replace("\u00df", "ss")  # only if NFKD somehow kept it
    )


def clean_field(text: str, max_len: int = 180) -> str:
    s = re.sub(r"[\r\n\t|]+", " ", str(text or "")).strip()
    s = re.sub(r"\s{2,}", " ", s)
    if len(s) > max_len:
        s = s[: max_len - 3].rstrip() + "..."
    return s


def is_valid_ip(val: str) -> str | None:
    try:
        ip = ipaddress.ip_address(val.strip())
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return None
        return str(ip)
    except ValueError:
        return None


def is_valid_domain(val: str) -> str | None:
    d = val.strip().lower().rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    if not d or is_valid_ip(d):
        return None
    if RE_DOMAIN.match(d):
        return d
    return None


def extract_host(url_or_host: str) -> str | None:
    s = url_or_host.strip()
    if "://" in s:
        try:
            host = urllib.parse.urlparse(s).hostname or ""
        except Exception:
            return None
    else:
        host = s.split("/")[0].split(":")[0]
    return host.strip().lower().rstrip(".") or None


def infer_affected_from_desc(desc: str) -> str:
    s = clean_field(desc, 220)
    patterns = [
        r"^(?:An? |The )?(?:vulnerability|issue|flaw|bug|improper [a-z ]+|sql injection|command injection|remote code execution|authentication bypass|path traversal|xss|buffer overflow|deserialization)[a-z ,-]*\bin\s+([A-Z0-9][A-Za-z0-9._/\- ]{2,65}?)(?:\s+(?:before|through|prior|up to|versions?|v?\d+\.\d+|allows|enables|could|may|leads|has|is)\b|[.,;])",
        r"^([A-Z0-9][A-Za-z0-9._/\- ]{2,65}?)\s+(?:versions?\s+|v?\d+\.\d+|before\s+|prior\s+to\s+|through\s+|<=|allows\s+|is\s+vulnerable|contains\s+|has\s+an?\s+|suffers\s+from)",
    ]
    for pat in patterns:
        m = re.search(pat, s, re.I)
        if m:
            cand = clean_field(m.group(1), 80).strip(" ,;:-")
            if len(cand) >= 3 and cand.lower() not in {"a", "an", "the", "this", "there", "some", "multiple", "certain"}:
                return cand
    return "See NVD advisory"


def load_cache() -> dict[str, str]:
    try:
        if CACHE_PATH.exists():
            data = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items()}
    except Exception:
        pass
    return {}


def save_cache(cache: dict[str, str]) -> None:
    try:
        # Keep most recent 25,000 entries to bound file size
        if len(cache) > 25000:
            items = sorted(cache.items(), key=lambda kv: kv[1], reverse=True)[:25000]
            cache = dict(items)
        atomic_write(CACHE_PATH, [json.dumps(cache)])
    except Exception:
        pass


def atomic_write(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def prune_rows(
    rows: list[tuple],
    keep_prefix: str | None = None,
) -> tuple[list[tuple], int]:
    """Drop rows older than the cutoff, keeping new/unparseable timestamps.

    Keeps rows whose reason starts with `keep_prefix` (e.g. live Feodo C2).
    Timestamp format is "<ts> | prio | ..." for 3-tuples, "<ts> | prio | type | ..."
    for hashes, so the timestamp is always index 0.

    Returns (kept_rows, pruned_count).
    """
    cutoff_rows = [r for r in rows if is_fresh_row(r, keep_prefix)]
    pruned = len(rows) - len(cutoff_rows)
    return cutoff_rows, pruned

PRUNE_CUTOFF = datetime.now(timezone.utc) - timedelta(days=30)

def is_fresh_row(row: tuple, keep_prefix: str | None = None) -> bool:
    """True if the indicator should be kept (fresh, unparseable ts, or exempt)."""
    if keep_prefix and len(row) >= 3 and str(row[2]).startswith(keep_prefix):
        return True
    ts = str(row[0]).strip()
    try:
        s = ts.replace("T", " ")
        if s.upper().endswith("UTC"):
            s = s[:-3]
        dt = datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt >= PRUNE_CUTOFF
    except Exception:
        # Unparseable timestamp: keep (a bad value must never evict a real indicator).
        return True

def prune_stale(
    ips: list[tuple[str, str, str]],
    hashes: list[tuple[str, str, str, str]],
    domains: list[tuple[str, str, str]],
    cutoff: datetime,
) -> tuple[list, list, list, int]:
    """Drop indicators older than 30 days (UTC) from ips/hashes/domains.

    CVEs are NOT pruned - CISA KEV entries stay valuable even when old.
    Unparseable timestamps are KEPT so a bad value can never evict a real indicator.
    Feodo Tracker C2 IPs are exempt from the 30-day cutoff so active botnet
    command-and-control infrastructure is never dropped.
    Returns (ips, hashes, domains, pruned_count).
    """
    global PRUNE_CUTOFF
    PRUNE_CUTOFF = cutoff

    ips, n_ips = prune_rows(ips, keep_prefix="Feodo Tracker:")
    hashes, n_hashes = prune_rows(hashes)
    domains, n_dom = prune_rows(domains)
    pruned = n_ips + n_hashes + n_dom
    print(
        f"prune cutoff={cutoff:%Y-%m-%d %H:%M:%S UTC} "
        f"ips={len(ips)} hashes={len(hashes)} domains={len(domains)} pruned={pruned}"
    )
    return ips, hashes, domains, pruned


def build_cves() -> tuple[list[tuple[str, str, str, str]], dict[str, int]]:
    records: dict[str, tuple[str, int, str, str]] = {}
    stats = {"cisa_kev": 0, "nvd": 0}

    def put(cve: str, ts: str, prio: int, affected: str, title: str) -> None:
        cve = cve.upper()
        cur = records.get(cve)
        if cur is None or prio > cur[1] or (prio == cur[1] and ts > cur[0]):
            records[cve] = (ts, prio, clean_field(affected, 110), clean_field(title, 180))

    # 1. CISA KEV (highest priority)
    kev = http_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    if isinstance(kev, dict):
        for v in kev.get("vulnerabilities", []):
            cve = (v.get("cveID") or "").strip()
            if not RE_CVE.fullmatch(cve):
                continue
            ts = norm_ts(v.get("dateAdded"))
            vendor = (v.get("vendorProject") or "").strip()
            product = (v.get("product") or "").strip()
            affected = f"{vendor} - {product}" if vendor and product else (vendor or product or "Unspecified")
            title = (v.get("vulnerabilityName") or v.get("shortDescription") or "Known Exploited Vulnerability").strip()
            tag = "[CISA KEV / Ransomware]" if (v.get("knownRansomwareCampaignUse") or "").strip().lower() == "known" else "[CISA KEV]"
            put(cve, ts, 3, ascii_safe(affected), f"{tag} {ascii_safe(title)}")
            stats["cisa_kev"] += 1

    # 2. Recent NVD Critical CVEs (CVSS v3 CRITICAL, last 60 days)
    now_utc = datetime.now(timezone.utc)
    start_iso = (now_utc - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%S.000")
    end_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%S.000")
    nvd_url = (
        "https://services.nvd.nist.gov/rest/json/cves/2.0"
        f"?cvssV3Severity=CRITICAL&pubStartDate={start_iso}&pubEndDate={end_iso}&resultsPerPage=200"
    )
    nvd = http_json(nvd_url, timeout=25)
    if isinstance(nvd, dict):
        for item in nvd.get("vulnerabilities", []):
            c = item.get("cve", {})
            cve = (c.get("id") or "").strip()
            if not RE_CVE.fullmatch(cve):
                continue
            ts = norm_ts(c.get("published"))
            descs = [d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"]
            desc = descs[0] if descs else "Critical Vulnerability (CVSS >= 9.0)"
            systems: list[str] = []
            for cfg in c.get("configurations", []):
                for node in cfg.get("nodes", []):
                    for cm in node.get("cpeMatch", []):
                        parts = (cm.get("criteria") or "").split(":")
                        if len(parts) >= 5:
                            vp = f"{parts[3].replace('_', ' ')} {parts[4].replace('_', ' ')}".strip()
                            if vp and vp not in systems:
                                systems.append(vp)
                        if len(systems) >= 3:
                            break
            affected = ", ".join(systems) if systems else infer_affected_from_desc(desc)
            affected = ascii_safe(affected)
            score = ""
            metrics = c.get("metrics", {})
            for key in ("cvssMetricV31", "cvssMetricV30"):
                arr = metrics.get(key)
                if arr:
                    base = arr[0].get("cvssData", {}).get("baseScore")
                    if base is not None:
                        score = f"CVSS {base}"
                        break
            prefix = f"[NVD {score}]" if score else "[NVD CRITICAL]"
            # Trim title to first sentence or 160 chars
            first_sent = ascii_safe(desc.split(". ")[0].strip().rstrip("."))
            put(cve, ts, 2, ascii_safe(affected), f"{prefix} {first_sent}")
            stats["nvd"] += 1

    rows = [(v[0], cve, v[2], v[3]) for cve, v in records.items()]
    rows.sort(key=lambda r: (r[0], r[1]), reverse=True)
    return rows, stats


def build_indicators(
    keys: dict[str, str], cache: dict[str, str]
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str, str]], list[tuple[str, str, str]], dict[str, int]]:
    ips: dict[str, tuple[str, int, str]] = {}
    hashes: dict[str, tuple[str, int, str, str]] = {}
    domains: dict[str, tuple[str, int, str]] = {}
    stats = {"feodo": 0, "threatfox": 0, "urlhaus": 0, "bazaar": 0, "otx": 0, "local": 0}

    def put_ip(ip: str, ts: str, prio: int, reason: str) -> None:
        v = is_valid_ip(ip)
        if not v:
            return
        cur = ips.get(v)
        if cur is None or prio > cur[1] or (prio == cur[1] and ts > cur[0]):
            ips[v] = (ts, prio, clean_field(reason, 180))

    def put_dom(dom: str, ts: str, prio: int, reason: str) -> None:
        v = is_valid_domain(dom)
        if not v:
            return
        cur = domains.get(v)
        if cur is None or prio > cur[1] or (prio == cur[1] and ts > cur[0]):
            domains[v] = (ts, prio, clean_field(reason, 180))

    def put_hash(hv: str, htype: str, ts: str, prio: int, reason: str) -> None:
        h = hv.strip().lower()
        if not h:
            return
        cur = hashes.get(h)
        if cur is None or prio > cur[1] or (prio == cur[1] and ts > cur[0]):
            hashes[h] = (ts, prio, htype, clean_field(reason, 180))

    # 1. Feodo Tracker JSON (zero-auth, verified HTTP 200)
    feodo = http_json("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
    if isinstance(feodo, list):
        for item in feodo:
            ip = item.get("ip_address", "")
            ts = norm_ts(item.get("last_online") or item.get("first_seen"))
            malware = item.get("malware") or "Botnet"
            port = item.get("port")
            status = item.get("status") or "active"
            put_ip(ip, ts, 4, f"Feodo Tracker: {malware} botnet C2 (port {port}, status: {status})")
            stats["feodo"] += 1

    # 2. Abuse.ch authenticated v1 APIs (reusing Auth-Key from ioc_update.sh if present)
    abuse_hdr = {"Auth-Key": keys["abusech"]} if "abusech" in keys else None
    if abuse_hdr:
        # 2a. ThreatFox last 7 days
        tf = http_json("https://threatfox-api.abuse.ch/api/v1/", headers=abuse_hdr, post_json={"query": "get_iocs", "days": 7})
        if isinstance(tf, dict) and isinstance(tf.get("data"), list):
            for row in tf["data"]:
                ts = norm_ts(row.get("first_seen") or row.get("last_seen"))
                ioc_val = str(row.get("ioc") or "").strip()
                ioc_type = str(row.get("ioc_type") or "").lower()
                threat = str(row.get("threat_type_desc") or row.get("threat_type") or "Malicious IOC").strip()
                malware = str(row.get("malware_printable") or row.get("malware") or "Malware").strip()
                conf = row.get("confidence_level")
                tags = row.get("tags") or []
                tag_str = f" [tags: {', '.join(tags[:4])}]" if isinstance(tags, list) and tags else ""
                conf_str = f", conf {conf}%" if conf is not None else ""
                reason = f"ThreatFox: {malware} - {threat}{conf_str}{tag_str}"
                if "ip" in ioc_type:
                    put_ip(ioc_val.split(":")[0], ts, 4, reason)
                elif "domain" in ioc_type or "url" in ioc_type:
                    host = extract_host(ioc_val)
                    if host:
                        if is_valid_ip(host):
                            put_ip(host, ts, 4, reason)
                        else:
                            put_dom(host, ts, 4, reason)
                elif "sha256" in ioc_type and RE_SHA256.fullmatch(ioc_val):
                    put_hash(ioc_val, "SHA256", ts, 4, reason)
                elif "md5" in ioc_type and RE_MD5.fullmatch(ioc_val):
                    put_hash(ioc_val, "MD5", ts, 4, reason)
                elif "sha1" in ioc_type and RE_SHA1.fullmatch(ioc_val):
                    put_hash(ioc_val, "SHA1", ts, 4, reason)
                stats["threatfox"] += 1

        # 2b. MalwareBazaar recent 100 samples
        mb = http_json("https://mb-api.abuse.ch/api/v1/", headers=abuse_hdr, post_form={"query": "get_recent", "selector": "100"})
        if isinstance(mb, dict) and isinstance(mb.get("data"), list):
            for row in mb["data"]:
                ts = norm_ts(row.get("first_seen"))
                sig = str(row.get("signature") or "").strip() or "Malware payload"
                ftype = str(row.get("file_type") or row.get("file_type_mime") or "").strip()
                fname = str(row.get("file_name") or "").strip()
                tags = row.get("tags") or []
                extra = ", ".join(x for x in (ftype, f"file: {fname}" if fname else "") if x)
                tag_str = f" [tags: {', '.join(tags[:4])}]" if isinstance(tags, list) and tags else ""
                reason = f"MalwareBazaar: {sig} malware sample"
                if sig.lower() == "malware payload":
                    reason = "MalwareBazaar: Unclassified malware sample"
                reason += (f" ({extra})" if extra else "") + tag_str
                for field, htype, rx in (("sha256_hash", "SHA256", RE_SHA256), ("md5_hash", "MD5", RE_MD5), ("sha1_hash", "SHA1", RE_SHA1)):
                    hv = str(row.get(field) or "").strip()
                    if rx.fullmatch(hv):
                        put_hash(hv, htype, ts, 4, reason)
                stats["bazaar"] += 1

        # 2c. URLhaus recent URLs
        uh = http_json("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/500/", headers=abuse_hdr)
        if isinstance(uh, dict) and isinstance(uh.get("urls"), list):
            for row in uh["urls"]:
                ts = norm_ts(row.get("date_added"))
                host = extract_host(str(row.get("host") or row.get("url") or ""))
                if not host:
                    continue
                threat = str(row.get("threat") or "malware_download").strip()
                status = str(row.get("url_status") or "online").strip()
                tags = row.get("tags") or []
                tag_str = f" [tags: {', '.join(tags[:4])}]" if isinstance(tags, list) and tags else ""
                reason = f"URLhaus: {threat} ({status}){tag_str}"
                if is_valid_ip(host):
                    put_ip(host, ts, 4, reason)
                else:
                    put_dom(host, ts, 4, reason)
                stats["urlhaus"] += 1

    # 3. AlienVault OTX subscribed pulses (reusing OTX key if present)
    if "otx" in keys:
        otx = http_json("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20", headers={"X-OTX-API-KEY": keys["otx"]})
        if isinstance(otx, dict) and isinstance(otx.get("results"), list):
            for pulse in otx["results"]:
                pname = clean_field(pulse.get("name") or "Active threat pulse", 90)
                pts = norm_ts(pulse.get("modified") or pulse.get("created"))
                for ind in pulse.get("indicators", []):
                    val = str(ind.get("indicator") or "").strip()
                    itype = str(ind.get("type") or "").lower()
                    its = norm_ts(ind.get("created"), fallback=pts)
                    reason = f"AlienVault OTX: {pname}"
                    if itype in ("ipv4", "ipv6"):
                        put_ip(val, its, 3, reason)
                    elif itype in ("domain", "hostname", "url"):
                        h = extract_host(val)
                        if h and not is_valid_ip(h):
                            put_dom(h, its, 3, reason)
                    elif itype == "filehash-sha256" and RE_SHA256.fullmatch(val):
                        put_hash(val, "SHA256", its, 3, reason)
                    elif itype == "filehash-sha1" and RE_SHA1.fullmatch(val):
                        put_hash(val, "SHA1", its, 3, reason)
                    elif itype == "filehash-md5" and RE_MD5.fullmatch(val):
                        put_hash(val, "MD5", its, 3, reason)
                    stats["otx"] += 1

    # 4. (REMOVED) The old Step 4 "Merge ALL local /root/.nanobot/workspace/ioc/*.txt"
    #    legacy ingest and the `ioc_update.sh` / "Static Pool" local placeholders
    #    were deliberately deleted. build_indicators() now ONLY pulls live upstream
    #    CTI APIs (Feodo, ThreatFox, MalwareBazaar, URLhaus, OTX) and never ingests
    #    legacy local files or static-pool placeholders.

    # Update cache with authoritative upstream timestamps
    for k, v in ips.items():
        if v[1] >= 3:
            cache[f"ip:{k}"] = v[0]
    for k, v in hashes.items():
        if v[1] >= 3:
            cache[f"h:{k}"] = v[0]
    for k, v in domains.items():
        if v[1] >= 3:
            cache[f"d:{k}"] = v[0]

    ip_rows = [(v[0], k, v[2]) for k, v in ips.items()]
    ip_rows.sort(key=lambda r: (r[0], r[1]), reverse=True)
    hash_rows = [(v[0], v[2], k, v[3]) for k, v in hashes.items()]
    hash_rows.sort(key=lambda r: (r[0], r[2]), reverse=True)
    dom_rows = [(v[0], k, v[2]) for k, v in domains.items()]
    dom_rows.sort(key=lambda r: (r[0], r[1]), reverse=True)
    return ip_rows, hash_rows, dom_rows, stats


def main() -> None:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    keys = load_keys()
    cache = load_cache()

    cves, cve_stats = build_cves()
    ips, hashes, domains, ind_stats = build_indicators(keys, cache)

    # 30-day TTL / aging: drop stale IP/hash/domain indicators before writing feeds.
    # CVEs are intentionally NOT pruned (CISA KEV remains valuable when older).
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    ips, hashes, domains, pruned_stale = prune_stale(ips, hashes, domains, cutoff)
    save_cache(cache)

    # 1. critical_cves.txt
    cve_lines = [
        "# Critical & Actively Exploited CVE Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}",
        f"# Total Entries: {len(cves)} (CISA KEV: {cve_stats['cisa_kev']}, NVD Critical 60d: {cve_stats['nvd']})",
        "# Format: REPORTED_TIME | CVE_ID | AFFECTED_SYSTEMS | CVE_TITLE",
        "",
    ] + [f"{ts} | {cve} | {aff} | {title}" for ts, cve, aff, title in cves]
    atomic_write(OUT_DIR / "critical_cves.txt", cve_lines)
    atomic_write(IOC_DIR / "ioc_cves.txt", cve_lines)

    # 2. ips.txt
    ip_lines = [
        "# Malicious IP Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}",
        f"# Total Entries: {len(ips)}",
        "# Format: REPORTED_TIME | IP | MALICIOUS_REASON",
        "",
    ] + [f"{ts} | {ip} | {reason}" for ts, ip, reason in ips]
    atomic_write(OUT_DIR / "ips.txt", ip_lines)

    # 3. hashes.txt
    hash_lines = [
        "# Malicious File Hash Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}",
        f"# Total Entries: {len(hashes)}",
        "# Format: REPORTED_TIME | TYPE | HASH | MALICIOUS_REASON",
        "",
    ] + [f"{ts} | {htype} | {hv} | {reason}" for ts, htype, hv, reason in hashes]
    atomic_write(OUT_DIR / "hashes.txt", hash_lines)

    # 4. domains.txt (public feed: shared CDN platforms dropped here so every
    # public domain feed is 100% safelist-clean; exact-match only, so
    # attacker subdomains such as *.workers.dev / *.duckdns.org are kept).
    shared_domains = [d for d in domains if d[1] in SHARED_CDN_SAFELIST]
    domains = [d for d in domains if d[1] not in SHARED_CDN_SAFELIST]
    dom_lines = [
        "# Malicious Domain Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}",
        f"# Total Entries: {len(domains)} (excludes {len(shared_domains)} shared CDN/platforms)",
        "# Format: REPORTED_TIME | DOMAIN | MALICIOUS_REASON",
        "",
    ] + [f"{ts} | {dom} | {reason}" for ts, dom, reason in domains]
    atomic_write(OUT_DIR / "domains.txt", dom_lines)

    # 5. pihole_blocklist.txt (Pi-hole hosts format with inline reason + timestamp, newest first)
    # Excluded shared platforms stay in domains.txt but are removed from the
    # Pi-hole list; they are tagged so the drop is auditable.
    excluded = [(ts, dom, f"{EXCLUDE_TAG} {reason}") for ts, dom, reason in domains if dom in PIHOLE_EXCLUDE_DOMAINS]
    pihole_domains = [(ts, dom, reason) for ts, dom, reason in domains if dom not in PIHOLE_EXCLUDE_DOMAINS]
    pi_lines = [
        "# Pi-hole Malicious Domain Blocklist (Sorted Newest First)",
        f"# Last Updated: {now_str}",
        f"# Total Domains: {len(pihole_domains)}",
        f"# Excluded shared platforms: {len(excluded)}",
        "# Format: 0.0.0.0 <domain> # REPORTED_TIME | MALICIOUS_REASON",
        "",
    ] + [f"0.0.0.0 {dom} # {ts} | {reason}" for ts, dom, reason in pihole_domains]
    atomic_write(OUT_DIR / "pihole_blocklist.txt", pi_lines)
    if excluded:
        excluded_lines = [
            "# Excluded from Pi-hole (shared platform / CDN / generic hosting):",
            "# Exact hostname match only - *.workers.dev and *.duckdns.org style subdomains still blocked.",
            "",
        ] + [f"{ts} | {dom} | {reason}" for ts, dom, reason in excluded]
        (OUT_DIR / "pihole_blocklist_excluded.txt").write_text("\n".join(excluded_lines) + "\n", encoding="utf-8")

    print(
        f"OK updated={now_str} cves={len(cves)} ips={len(ips)} hashes={len(hashes)} "
        f"domains={len(domains)} pruned_stale={pruned_stale} keys={sorted(keys.keys())} stats={ind_stats}"
    )


if __name__ == "__main__":
    main()
