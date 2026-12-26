#!/usr/bin/env python3
"""Fetch authenticated CTI feeds with smart per-source TTL caching and merge into
/root/.nanobot/workspace/ioc/pihole/*.txt (pure ASCII, newest first)."""

from __future__ import annotations

import ipaddress, json, os, re, tempfile, time, unicodedata, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

IOC_DIR = Path(os.getenv("IOC_DIR", "/root/.nanobot/workspace/ioc"))
OUT_DIR = Path(os.getenv("OUT_DIR", str(IOC_DIR / "pihole")))
ENV_FILE = Path(os.getenv("IOC_ENV_FILE", "/root/.nanobot/workspace/.env.ioc"))
UPDATE_SH = Path("/root/.nanobot/workspace/scripts/ioc_update.sh")
API_CACHE = IOC_DIR / ".auth_api_cache.json"
TIMEOUT = 20
UA = "nanobot-ioc-auth/1.0"

RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
RE_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")
RE_SHA1 = re.compile(r"\b[0-9a-fA-F]{40}\b")
RE_MD5 = re.compile(r"\b[0-9a-fA-F]{32}\b")
RE_DOMAIN = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
RE_TS = re.compile(r"(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?)")

PIHOLE_EXCLUDE = {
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

CHAR_MAP = str.maketrans({
    "\u2014": "-", "\u2013": "-", "\u2012": "-", "\u2010": "-", "\u2212": "-",
    "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2026": "...",
    "\u00a0": " ", "\u0131": "i", "\u0130": "I",
})


def ascii_clean(text: str, max_len: int = 180) -> str:
    s = str(text or "").translate(CHAR_MAP)
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode("ascii")
    s = re.sub(r"[\r\n\t|]+", " ", s).strip()
    s = re.sub(r"\s{2,}", " ", s)
    return s[: max_len - 3].rstrip() + "..." if len(s) > max_len else s


def norm_ts(raw: str | None, fallback: str) -> str:
    if raw:
        m = RE_TS.search(str(raw).strip())
        if m:
            v = m.group(1).replace("T", " ")
            if len(v) == 10:
                return f"{v} 00:00:00 UTC"
            if len(v) == 16:
                return f"{v}:00 UTC"
            return f"{v[:19]} UTC"
    return fallback


def valid_ip(val: str) -> str | None:
    try:
        ip = ipaddress.ip_address(val.strip())
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return None
        return str(ip)
    except ValueError:
        return None


def valid_domain(val: str) -> str | None:
    d = val.strip().lower().rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    if not d or valid_ip(d):
        return None
    return d if RE_DOMAIN.match(d) else None


def infer_affected(desc: str) -> str:
    s = ascii_clean(desc, 220)
    for pat in (
        r"^(?:An? |The )?(?:vulnerability|issue|flaw|bug|improper [a-z ]+|sql injection|command injection|remote code execution|authentication bypass|path traversal|xss|buffer overflow|deserialization)[a-z ,-]*\bin\s+([A-Z0-9][A-Za-z0-9._/\- ]{2,65}?)(?:\s+(?:before|through|prior|up to|versions?|v?\d+\.\d+|allows|enables|could|may|leads|has|is)\b|[.,;])",
        r"^([A-Z0-9][A-Za-z0-9._/\- ]{2,65}?)\s+(?:versions?\s+|v?\d+\.\d+|before\s+|prior\s+to\s+|through\s+|<=|allows\s+|is\s+vulnerable|contains\s+|has\s+an?\s+|suffers\s+from)",
    ):
        m = re.search(pat, s, re.I)
        if m:
            cand = ascii_clean(m.group(1), 80).strip(" ,;:-")
            if len(cand) >= 3 and cand.lower() not in {"a", "an", "the", "this", "there", "some", "multiple", "certain"}:
                return cand
    return "See NVD advisory"


def load_keys() -> dict[str, str]:
    keys: dict[str, str] = {}
    for k in ("VULNCHECK_API_KEY", "NVD_API_KEY", "CROWDSEC_API_KEY", "MALTIVERSE_API_KEY",
              "ABUSEIPDB_API_KEY", "HYBRID_API_KEY", "PULSEDIVE_API_KEY"):
        if os.getenv(k):
            keys[k] = os.getenv(k, "").strip()
    if ENV_FILE.exists():
        for ln in ENV_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k, v = k.strip().replace("export ", ""), v.strip().strip('"').strip("'")
            if k and v:
                keys[k] = v
    if UPDATE_SH.exists():
        text = UPDATE_SH.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'^\s*(?:export\s+)?([A-Z0-9_]+)=["\']?([^"\'\s#]+)["\']?', text, re.M):
            k, v = m.group(1).upper(), m.group(2)
            if len(v) < 16:
                continue
            if "ABUSEIPDB" in k:
                keys.setdefault("ABUSEIPDB_API_KEY", v)
            elif "HYBRID" in k:
                keys.setdefault("HYBRID_API_KEY", v)
            elif "PULSEDIVE" in k:
                keys.setdefault("PULSEDIVE_API_KEY", v)
    return keys


def http_json(url: str, headers: dict[str, str] | None = None, timeout: int = TIMEOUT) -> tuple[int, dict | list | None]:
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=hdrs), timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return 0, None


def atomic_write(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=path.suffix or ".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_pipe(path: Path) -> list[list[str]]:
    if not path.exists():
        return []
    return [[c.strip() for c in ln.strip().split("|")] for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip() and not ln.strip().startswith("#")]


def cached_fetch(api_cache: dict, name: str, ttl_sec: int, fn) -> tuple[int, dict]:
    now = int(time.time())
    entry = api_cache.get(name)
    if isinstance(entry, dict) and (now - int(entry.get("ts", 0))) < ttl_sec and entry.get("data"):
        return 200, entry["data"]
    code, fresh = fn()
    if fresh and any(fresh.get(k) for k in ("cves", "ips", "hashes", "domains", "ip_notes")):
        api_cache[name] = {"ts": now, "data": fresh}
        return code, fresh
    return code, (entry["data"] if isinstance(entry, dict) and entry.get("data") else {})


def fetch_vulncheck(key: str, now_str: str) -> tuple[int, dict]:
    out = {"cves": []}
    code, data = http_json("https://api.vulncheck.com/v3/index/vulncheck-kev?limit=300", headers={"Authorization": f"Bearer {key}"}, timeout=25)
    if code != 200 or not isinstance(data, dict):
        return code, out
    for item in data.get("data") or []:
        cl = item.get("cve") or []
        cid = str(cl[0] if isinstance(cl, list) and cl else cl or "").strip().upper()
        if not RE_CVE.fullmatch(cid):
            continue
        ts = norm_ts(item.get("date_added"), now_str)
        v, p = ascii_clean(item.get("vendorProject") or "", 60), ascii_clean(item.get("product") or "", 60)
        aff = f"{v} - {p}" if v and p else (v or p or "Unspecified")
        name = ascii_clean(item.get("vulnerabilityName") or item.get("shortDescription") or "Actively exploited vulnerability", 160)
        ransom = str(item.get("knownRansomwareCampaignUse") or "").lower() == "known"
        xdbs = len(item.get("vulncheck_xdb") or [])
        tag = "[VulnCheck KEV / Ransomware]" if ransom else "[VulnCheck KEV]"
        out["cves"].append([ts, cid, aff, ascii_clean(f"{tag} {name}" + (f" ({xdbs} exploits)" if xdbs else ""), 180)])
    return code, out


def fetch_nvd(key: str, now_str: str) -> tuple[int, dict]:
    out = {"cves": []}
    now_dt = datetime.now(timezone.utc)
    s_iso = (now_dt - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%S.000")
    e_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cvssV3Severity=CRITICAL&pubStartDate={s_iso}&pubEndDate={e_iso}&resultsPerPage=200"
    code, data = http_json(url, headers={"apiKey": key}, timeout=25)
    if code != 200 or not isinstance(data, dict):
        return code, out
    for item in data.get("vulnerabilities") or []:
        c = item.get("cve") or {}
        cid = str(c.get("id") or "").strip().upper()
        if not RE_CVE.fullmatch(cid):
            continue
        ts = norm_ts(c.get("published"), now_str)
        descs = [d.get("value", "") for d in c.get("descriptions") or [] if d.get("lang") == "en"]
        desc = ascii_clean(descs[0] if descs else "Critical Vulnerability (CVSS >= 9.0)", 220)
        systems = []
        for cfg in c.get("configurations") or []:
            for node in cfg.get("nodes") or []:
                for cm in node.get("cpeMatch") or []:
                    parts = (cm.get("criteria") or "").split(":")
                    if len(parts) >= 5:
                        vp = ascii_clean(f"{parts[3].replace('_', ' ')} {parts[4].replace('_', ' ')}", 50)
                        if vp and vp not in systems:
                            systems.append(vp)
                    if len(systems) >= 3:
                        break
        aff = ", ".join(systems) if systems else infer_affected(desc)
        score = None
        for mk in ("cvssMetricV31", "cvssMetricV30"):
            arr = (c.get("metrics") or {}).get(mk)
            if arr:
                score = (arr[0].get("cvssData") or {}).get("baseScore")
                if score is not None:
                    break
        pfx = f"[NVD CVSS {score}]" if score is not None else "[NVD CRITICAL]"
        out["cves"].append([ts, cid, aff, ascii_clean(f"{pfx} {desc.split('. ')[0].rstrip('.')}", 180)])
    return code, out


def fetch_abuseipdb(key: str, now_str: str) -> tuple[int, dict]:
    out = {"ips": []}
    code, data = http_json("https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit=1000", headers={"Key": key}, timeout=25)
    if code != 200 or not isinstance(data, dict):
        return code, out
    for item in data.get("data") or []:
        ip = valid_ip(str(item.get("ipAddress") or ""))
        if not ip:
            continue
        ts = norm_ts(item.get("lastReportedAt"), now_str)
        conf = item.get("abuseConfidenceScore", 90)
        cc = item.get("countryCode") or ""
        out["ips"].append([ts, ip, f"AbuseIPDB: High-confidence abusive IP (conf {conf}%" + (f", country {cc})" if cc else ")")])
    return code, out


def fetch_hybrid(key: str, now_str: str) -> tuple[int, dict]:
    out = {"hashes": [], "domains": [], "ips": []}
    code, data = http_json("https://www.hybrid-analysis.com/api/v2/feed/latest", headers={"api-key": key, "User-Agent": "Falcon Sandbox"}, timeout=25)
    if code != 200 or not isinstance(data, dict):
        return code, out
    for item in data.get("data") or []:
        verdict, tscore = str(item.get("verdict") or "").lower(), item.get("threat_score") or 0
        if verdict != "malicious" and tscore < 70:
            continue
        ts = norm_ts(item.get("analysis_start_time"), now_str)
        fam = ascii_clean(item.get("vx_family") or "Malware", 50)
        ftype = ascii_clean(item.get("type_short") or item.get("type") or "", 30)
        reason = ascii_clean(f"Hybrid Analysis: {fam} malicious sandbox sample (score {tscore}/100" + (f", {ftype})" if ftype else ")"), 180)
        for field, ht, rx in (("sha256", "SHA256", RE_SHA256), ("md5", "MD5", RE_MD5), ("sha1", "SHA1", RE_SHA1)):
            hv = str(item.get(field) or "").strip().lower()
            if rx.fullmatch(hv):
                out["hashes"].append([ts, ht, hv, reason])
        # Note: Hybrid Analysis item["domains"] includes all background VM/browser/CDN DNS
        # queries (Google, YouTube, PyPI, GitHub, Steam, CRLs) and causes heavy DNS false positives.
        # Keep Hybrid Analysis hashes only for high-confidence IOCs.
        for ip_s in item.get("hosts") or []:
            ip = valid_ip(str(ip_s))
            if ip:
                out["ips"].append([ts, ip, ascii_clean(f"Hybrid Analysis: Contacted by {fam} sample", 180)])
    return code, out


def fetch_pulsedive(key: str, now_str: str) -> tuple[int, dict]:
    out = {"ips": [], "domains": []}
    code, data = http_json(f"https://pulsedive.com/api/explore.php?q={urllib.parse.quote('risk=critical')}&limit=100&key={urllib.parse.quote(key)}", timeout=20)
    if code != 200 or not isinstance(data, dict):
        return code, out
    for item in data.get("results") or []:
        val, itype = str(item.get("indicator") or "").strip(), str(item.get("type") or "").lower()
        ts = norm_ts(item.get("stamp_seen") or item.get("stamp_updated"), now_str)
        reason = f"Pulsedive: Critical-risk threat indicator (risk: {ascii_clean(item.get('risk') or 'critical', 20)})"
        if itype == "ip" and valid_ip(val):
            out["ips"].append([ts, valid_ip(val), reason])
        elif itype == "domain" and valid_domain(val):
            out["domains"].append([ts, valid_domain(val), reason])
    return code, out


def fetch_crowdsec(key: str, seed_ips: list[str], now_str: str) -> tuple[int, dict]:
    out = {"ips": [], "ip_notes": {}}
    code, data = http_json(f"https://cti.api.crowdsec.net/v2/smoke/search?query={urllib.parse.quote('reputation:malicious')}&limit=50", headers={"x-api-key": key}, timeout=20)
    if code == 200 and isinstance(data, dict) and isinstance(data.get("items"), list):
        for item in data["items"]:
            ip = valid_ip(str(item.get("ip") or ""))
            if not ip:
                continue
            ts = norm_ts(item.get("last_seen") or item.get("first_seen"), now_str)
            behaviors = [b.get("label") or b.get("name") for b in item.get("behaviors") or [] if isinstance(b, dict)]
            cves_l = [str(c) for c in (item.get("cves") or [])][:3]
            tags = [ascii_clean(x, 35) for x in (behaviors[:3] + cves_l) if x]
            out["ips"].append([ts, ip, ascii_clean(f"CrowdSec CTI: Malicious attacker IP (score {item.get('score', '?')}/5)" + (f" [tags: {', '.join(tags)}]" if tags else ""), 180)])
        return code, out
    last_code = code
    for ip in seed_ips[:10]:
        c2, d2 = http_json(f"https://cti.api.crowdsec.net/v2/smoke/{ip}", headers={"x-api-key": key}, timeout=12)
        last_code = c2
        if c2 != 200 or not isinstance(d2, dict):
            if c2 in (401, 403, 429):
                break
            continue
        rep = str(d2.get("reputation") or "").lower()
        behaviors = [b.get("label") or b.get("name") for b in d2.get("behaviors") or [] if isinstance(b, dict)]
        cves_l = [str(c) for c in (d2.get("cves") or [])][:3]
        noise = d2.get("background_noise") or ""
        parts = [x for x in (f"rep:{rep}" if rep else "", f"noise:{noise}" if noise else "", *behaviors[:2], *cves_l) if x]
        if parts:
            out["ip_notes"][ip] = [norm_ts((d2.get("history") or {}).get("last_seen"), now_str), ascii_clean(f"CrowdSec CTI ({', '.join(parts)})", 100)]
    return last_code, out


def fetch_maltiverse(key: str, now_str: str) -> tuple[int, dict]:
    out = {"ips": [], "domains": [], "hashes": []}
    code, data = http_json(f"https://api.maltiverse.com/search?query={urllib.parse.quote('classification:malicious')}&size=100", headers={"Authorization": f"Bearer {key}"}, timeout=20)
    if code != 200 or not isinstance(data, dict):
        return code, out
    items = data.get("hits", {}).get("hits") if isinstance(data.get("hits"), dict) else data.get("result") or data.get("results") or []
    for raw_item in items:
        item = raw_item.get("_source", raw_item) if isinstance(raw_item, dict) else {}
        if not isinstance(item, dict):
            continue
        ts = norm_ts(item.get("modification_time") or item.get("creation_time"), now_str)
        bl = item.get("blacklist") or []
        desc = ascii_clean((bl[0].get("description") if bl and isinstance(bl[0], dict) else "") or "Malicious indicator", 90)
        tags = [ascii_clean(t, 25) for t in (item.get("tag") or []) if t][:4]
        reason = ascii_clean(f"Maltiverse: {desc}" + (f" [tags: {', '.join(tags)}]" if tags else ""), 180)
        itype = str(item.get("type") or "").lower()
        if item.get("ip_addr") or itype == "ip":
            ip = valid_ip(str(item.get("ip_addr") or ""))
            if ip:
                out["ips"].append([ts, ip, reason])
        elif item.get("hostname") or itype == "hostname":
            dom = valid_domain(str(item.get("hostname") or ""))
            if dom:
                out["domains"].append([ts, dom, reason])
        elif item.get("sha256") or itype == "sample":
            for fld, ht, rx in (("sha256", "SHA256", RE_SHA256), ("md5", "MD5", RE_MD5), ("sha1", "SHA1", RE_SHA1)):
                hv = str(item.get(fld) or "").strip().lower()
                if rx.fullmatch(hv):
                    out["hashes"].append([ts, ht, hv, reason])
    return code, out


def main() -> None:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    keys = load_keys()
    api_cache: dict = {}
    if API_CACHE.exists():
        try:
            api_cache = json.loads(API_CACHE.read_text(encoding="utf-8"))
        except Exception:
            api_cache = {}

    cves = {c[1].upper(): (c[0], c[2], " | ".join(c[3:])) for c in read_pipe(OUT_DIR / "critical_cves.txt") if len(c) >= 4}
    ips = {c[1]: (c[0], " | ".join(c[2:])) for c in read_pipe(OUT_DIR / "ips.txt") if len(c) >= 3}
    hashes = {c[2].lower(): (c[0], c[1].upper(), " | ".join(c[3:])) for c in read_pipe(OUT_DIR / "hashes.txt") if len(c) >= 4}
    domains = {c[1].lower(): (c[0], " | ".join(c[2:])) for c in read_pipe(OUT_DIR / "domains.txt") if len(c) >= 3}

    stats: dict[str, str] = {}
    seed_ips = [k for k, _ in sorted(ips.items(), key=lambda kv: kv[1][0], reverse=True)[:15]]

    jobs = [
        ("vulncheck", "VULNCHECK_API_KEY", 7200, lambda k: fetch_vulncheck(k, now_str)),
        ("nvd", "NVD_API_KEY", 3600, lambda k: fetch_nvd(k, now_str)),
        ("abuseipdb", "ABUSEIPDB_API_KEY", 21600, lambda k: fetch_abuseipdb(k, now_str)),
        ("hybrid", "HYBRID_API_KEY", 3600, lambda k: fetch_hybrid(k, now_str)),
        ("pulsedive", "PULSEDIVE_API_KEY", 7200, lambda k: fetch_pulsedive(k, now_str)),
        ("crowdsec", "CROWDSEC_API_KEY", 21600, lambda k: fetch_crowdsec(k, seed_ips, now_str)),
        ("maltiverse", "MALTIVERSE_API_KEY", 7200, lambda k: fetch_maltiverse(k, now_str)),
    ]

    for name, env_k, ttl, fn in jobs:
        key = keys.get(env_k)
        if not key:
            stats[name] = "no_key"
            continue
        code, res = cached_fetch(api_cache, name, ttl, lambda f=fn, k=key: f(k))
        added = 0
        for ts, cid, aff, title in res.get("cves") or []:
            cur = cves.get(cid)
            if cur is None or (name == "vulncheck" and "[CISA KEV" not in cur[2]):
                cves[cid] = (ts, aff, title)
                added += 1
        for ts, ip, reason in res.get("ips") or []:
            if ip not in ips or any(w in ips[ip][1] for w in ("Local IOC", "CINS", "Blocklist.de")):
                ips[ip] = (ts, reason)
                added += 1
        for ip, np in (res.get("ip_notes") or {}).items():
            if ip in ips and "CrowdSec CTI" not in ips[ip][1]:
                ips[ip] = (ips[ip][0], ascii_clean(f"{ips[ip][1]}; {np[1]}", 180))
                added += 1
        for ts, ht, hv, reason in res.get("hashes") or []:
            if hv not in hashes or "Unclassified" in hashes[hv][2]:
                hashes[hv] = (ts, ht, reason)
                added += 1
        for ts, dom, reason in res.get("domains") or []:
            if dom not in domains or "Local IOC" in domains[dom][1]:
                domains[dom] = (ts, reason)
                added += 1
        stats[name] = f"http{code}:+{added}"

    try:
        atomic_write(API_CACHE, [json.dumps(api_cache)])
    except Exception:
        pass

    cve_rows = sorted(((v[0], k, v[1], v[2]) for k, v in cves.items()), key=lambda r: (r[0], r[1]), reverse=True)
    ip_rows = sorted(((v[0], k, v[1]) for k, v in ips.items()), key=lambda r: (r[0], r[1]), reverse=True)
    hash_rows = sorted(((v[0], v[1], k, v[2]) for k, v in hashes.items()), key=lambda r: (r[0], r[2]), reverse=True)
    dom_rows = sorted(((v[0], k, v[1]) for k, v in domains.items()), key=lambda r: (r[0], r[1]), reverse=True)

    pi_doms = [r for r in dom_rows if r[1] not in PIHOLE_EXCLUDE]
    ex_doms = [r for r in dom_rows if r[1] in PIHOLE_EXCLUDE]

    atomic_write(OUT_DIR / "critical_cves.txt", [
        "# Critical & Actively Exploited CVE Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}", f"# Total Entries: {len(cve_rows)}",
        "# Sources: CISA KEV, VulnCheck KEV, NVD Critical, GitHub Security Advisories (GHSA)",
        "# Format: REPORTED_TIME | CVE_ID | AFFECTED_SYSTEMS | CVE_TITLE", "",
    ] + [f"{ts} | {cid} | {aff} | {title}" for ts, cid, aff, title in cve_rows])

    atomic_write(OUT_DIR / "ips.txt", [
        "# Malicious IP Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}", f"# Total Entries: {len(ip_rows)}",
        "# Format: REPORTED_TIME | IP | MALICIOUS_REASON", "",
    ] + [f"{ts} | {ip} | {reason}" for ts, ip, reason in ip_rows])

    atomic_write(OUT_DIR / "hashes.txt", [
        "# Malicious File Hash Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}", f"# Total Entries: {len(hash_rows)}",
        "# Format: REPORTED_TIME | TYPE | HASH | MALICIOUS_REASON", "",
    ] + [f"{ts} | {ht} | {hv} | {reason}" for ts, ht, hv, reason in hash_rows])

    atomic_write(OUT_DIR / "domains.txt", [
        "# Malicious Domain Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}", f"# Total Entries: {len(dom_rows)}",
        "# Format: REPORTED_TIME | DOMAIN | MALICIOUS_REASON", "",
    ] + [f"{ts} | {dom} | {reason}" for ts, dom, reason in dom_rows])

    atomic_write(OUT_DIR / "pihole_blocklist.txt", [
        "# Pi-hole Malicious Domain Blocklist (Internal DNS Only - Sorted Newest First)",
        f"# Last Updated: {now_str}", f"# Total Domains: {len(pi_doms)}", f"# Excluded shared platforms: {len(ex_doms)}",
        "# Format: 0.0.0.0 <domain> # REPORTED_TIME | MALICIOUS_REASON", "",
    ] + [f"0.0.0.0 {dom} # {ts} | {reason}" for ts, dom, reason in pi_doms])

    atomic_write(OUT_DIR / "pihole_blocklist_excluded.txt", [
        "# Excluded Shared Platform / CDN Domains (Internal Audit Log)",
        f"# Last Updated: {now_str}", f"# Total Excluded: {len(ex_doms)}", "",
    ] + [f"{ts} | {dom} | {reason} [shared platform, excluded from pihole]" for ts, dom, reason in ex_doms])

    print(f"AUTH_OK updated={now_str} cves={len(cve_rows)} ips={len(ip_rows)} hashes={len(hash_rows)} domains={len(dom_rows)} loaded={sorted(keys.keys())} stats={stats}")


if __name__ == "__main__":
    main()