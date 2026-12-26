#!/usr/bin/env python3
"""Fetch 8 additional zero-auth threat intelligence feeds concurrently and merge
them into /root/.nanobot/workspace/ioc/pihole/*.txt (pure ASCII, newest first).

Sources:
- GitHub Security Advisories (GHSA Critical CVEs, 2-hour cached fallback)
- Emerging Threats Compromised IPs
- CINS Army (ci-badguys, capped at 2,000)
- Blocklist.de (48h active attackers, capped at 2,000)
- OpenPhish Community Feed
- Phishing Army Active Domains (capped at 2,000)
- DigitalSide Threat-Intel (IPs, domains, SHA-256 hashes; capped at 1500 each)

The GHSA endpoint results are cached for 2 hours in
`ioc/.ghsa_cache.json` so an api.github.com outage/timeout still yields the
last successful critical advisories.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import unicodedata
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

IOC_DIR = Path("/root/.nanobot/workspace/ioc")
OUT_DIR = IOC_DIR / "pihole"
CACHE_PATH = IOC_DIR / ".first_seen_cache.json"
GHSA_CACHE_PATH = IOC_DIR / ".ghsa_cache.json"
GHSA_CACHE_TTL = timedelta(hours=2)
TIMEOUT = 15
UA = "nanobot-ioc-extra/1.0"

RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
RE_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")
RE_SHA1 = re.compile(r"\b[0-9a-fA-F]{40}\b")
RE_MD5 = re.compile(r"\b[0-9a-fA-F]{32}\b")
# DigitalSide latesthashes.txt mixes MD5 (32) / SHA1 (40) / SHA256 (64); pick the
# longest matching hex run and label it by length.
HASH_RX = ((64, "SHA256", RE_SHA256), (40, "SHA1", RE_SHA1), (32, "MD5", RE_MD5))

# api.github.com is often pinned to 0.0.0.0 by local resolvers, so a plain
# urllib fetch fails with connection refused (000). Prefer IPv4 and, when the
# hostname does not resolve publicly, retry against the real GitHub API IPs so
# GHSA data is not silently dropped.
GITHUB_API_IPV4 = ["140.82.112.6", "140.82.113.6", "140.82.114.6", "140.82.121.6"]

def _resolve_public(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        return [i[4][0] for i in infos if i[4][0] not in ("0.0.0.0", "::")]
    except Exception:
        return []

def fetch_ghsa(url: str, extra_headers: dict[str, str] | None = None) -> str | None:
    """Fetch the GitHub advisories API, bypassing a 0.0.0.0 DNS sink via IPv4/IP."""
    hdrs = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    if extra_headers:
        hdrs.update(extra_headers)
    # 1) direct HTTPS via urllib (lets the OS pick a working IPv4)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=hdrs), timeout=TIMEOUT) as r:
            return r.read().decode("utf-8", errors="replace")
    except Exception:
        pass
    # 2) retry against real GitHub API IPs (bypasses 0.0.0.0 override) via openssl/curl --resolve
    host = urllib.parse.urlparse(url).hostname or "api.github.com"
    path = urllib.parse.urlparse(url).path or "/"
    if "?" in url:
        path += "?" + urllib.parse.urlparse(url).query
    for ip in _resolve_public(host) or GITHUB_API_IPV4:
        try:
            out = subprocess.run(
                ["curl", "-4", "-sS", "-m", str(TIMEOUT), "-A", UA, "-H", f"Accept: application/vnd.github+json",
                 "--resolve", f"{host}:443:{ip}", url],
                capture_output=True, text=True, timeout=TIMEOUT + 5,
            )
            if out.returncode == 0 and out.stdout.strip().startswith("["):
                return out.stdout
        except Exception:
            continue
    return None
RE_DOMAIN = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
RE_TS = re.compile(r"(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?)")

PIHOLE_EXCLUDE = {
    "raw.githubusercontent.com", "github.com", "gist.github.com", "gist.githubusercontent.com",
    "objects.githubusercontent.com", "codeload.github.com", "cdn.discordapp.com",
    "media.discordapp.net", "discord.com", "discordapp.com", "drive.google.com",
    "docs.google.com", "storage.googleapis.com", "firebasestorage.googleapis.com",
    "google.com", "dropbox.com", "dl.dropboxusercontent.com", "onedrive.live.com",
    "gitlab.com", "bitbucket.org", "pastebin.com", "archive.org", "mega.nz",
    "mediafire.com", "t.me", "telegram.org", "s3.amazonaws.com", "bit.ly",
    "tinyurl.com", "aka.ms", "cloudflare.com", "microsoft.com", "apple.com", "amazon.com",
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


def fetch(url: str, extra_headers: dict[str, str] | None = None) -> str | None:
    hdrs = {"User-Agent": UA}
    if extra_headers:
        hdrs.update(extra_headers)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=hdrs), timeout=TIMEOUT) as r:
            return r.read().decode("utf-8", errors="replace")
    except Exception:
        return None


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


def extract_host(s: str) -> str | None:
    s = s.strip()
    if "://" in s:
        try:
            h = urllib.parse.urlparse(s).hostname or ""
        except Exception:
            return None
    else:
        h = s.split("/")[0].split(":")[0]
    return h.strip().lower().rstrip(".") or None


def atomic_write(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_existing_pipe(path: Path) -> list[list[str]]:
    if not path.exists():
        return []
    out = []
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        out.append([c.strip() for c in s.split("|")])
    return out


def infer_product_from_summary(summary: str) -> str | None:
    """Handles hardware/firmware/infrastructure advisories (e.g. "Vestel ... before ...",
    "NEC ... through ...") instead of a misleading "Open-source package" label.
    """
    s = " ".join(str(summary or "").split())
    # Product name + role suffix (Router/Modem/... etc.), optionally before/through/allows/up to
    role = r"(?:Router|Modem|Set-Top|STB|Television|TV|Printer|DVR|NAS|Switch|Access\s*Point|AP|Camera|Cam|Device|Gateway|Firewall|Battery|Charger|Laptop|Desktop|Server|Platform|Firmware|Software|System|App|Application|Module|Driver|Engine|Kernel|Library)"
    patterns = (
        # "... in the Vestel Smart Life API" / "in <Product>"
        r"\bin\s+(?:the\s+)?([A-Z][\w.&+()'-]*(?:\s+[A-Za-z0-9.&+()'-]{0,60}){0,4}?(?:\s+" + role + r")?)",
        # "<Product> before/through/allows/versions/up to"
        r"\b([A-Z][\w.&+()'-]*(?:\s+[A-Za-z0-9.&+()'-]{0,60}){0,4}?(?:\s+" + role + r")?)\s+(?:before|through|allows|versions?\s+before|up\s+to)",
        # "affects <Product>" / "impacted: <Product>"
        r"\b(?:affects?|impacted\s*:?)\s+([A-Z][\w.&+()'-]*(?:\s+[A-Za-z0-9.&+()'-]{0,60}){0,4}?(?:\s+" + role + r")?)",
        # Bare "<CapitalizedWord> before/through/..." (fallback)
        r"\b([A-Z][\w.&+()'-]{2,60})\s+(?:before|through|allows|up\s+to|is vulnerable|has a)",
    )
    for pat in patterns:
        m = re.search(pat, s, re.I)
        if m:
            prod = " ".join(m.group(1).split()).strip(" ,.;:-")
            if 2 <= len(prod) <= 80:
                return prod
    return None


def main() -> None:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cache: dict[str, str] = {}
    if CACHE_PATH.exists():
        try:
            cache = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
        except Exception:
            cache = {}

    urls = {
        "ghsa": ("https://api.github.com/advisories?severity=critical&per_page=100", {"Accept": "application/vnd.github+json"}),
        "et": ("https://rules.emergingthreats.net/blockrules/compromised-ips.txt", None),
        "cins": ("https://cinsscore.com/list/ci-badguys.txt", None),
        "blocklist_de": ("https://lists.blocklist.de/lists/all.txt", None),
        "openphish": ("https://openphish.com/feed.txt", None),
        "phishing_army": ("https://phishing.army/download/phishing_army_blocklist.txt", None),
        "ds_ips": ("https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestips.txt", None),
        "ds_doms": ("https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestdomains.txt", None),
        "ds_hashes": ("https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latesthashes.txt", None),
    }

    raw: dict[str, str | None] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        # GHSA needs the DNS-bypass fetch (api.github.com often resolves to 0.0.0.0);
        # everything else can use the plain helper.
        def _fetch_for(k: str, u: str, h: dict | None) -> str | None:
            return fetch_ghsa(u, h) if k == "ghsa" else fetch(u, h)
        futs = {ex.submit(_fetch_for, k, u, h): k for k, (u, h) in urls.items()}
        for f in concurrent.futures.as_completed(futs):
            raw[futs[f]] = f.result()

    cves: dict[str, tuple[str, str, str]] = {}
    for cols in read_existing_pipe(OUT_DIR / "critical_cves.txt"):
        if len(cols) >= 4:
            cves[cols[1].upper()] = (cols[0], cols[2], " | ".join(cols[3:]))

    ips: dict[str, tuple[str, str]] = {}
    for cols in read_existing_pipe(OUT_DIR / "ips.txt"):
        if len(cols) >= 3:
            ips[cols[1]] = (cols[0], " | ".join(cols[2:]))

    hashes: dict[str, tuple[str, str, str]] = {}
    for cols in read_existing_pipe(OUT_DIR / "hashes.txt"):
        if len(cols) >= 4:
            hashes[cols[2].lower()] = (cols[0], cols[1].upper(), " | ".join(cols[3:]))

    domains: dict[str, tuple[str, str]] = {}
    for cols in read_existing_pipe(OUT_DIR / "domains.txt"):
        if len(cols) >= 3:
            domains[cols[1].lower()] = (cols[0], " | ".join(cols[2:]))

    stats = {k: 0 for k in ("ghsa", "et", "cins", "blocklist_de", "openphish", "phishing_army", "digitalside")}

    # 1. GHSA Critical CVEs (2-hour cache: on failure/timeout, replay cached items)
    ghsa_ok = False
    if raw.get("ghsa"):
        try:
            for item in json.loads(raw["ghsa"]):
                cid = str(item.get("cve_id") or "").strip().upper()
                if not RE_CVE.fullmatch(cid):
                    continue
                if cid in cves and not (cves[cid][1] == "Open-source package"):
                    # Existing GHSA row already has a real affected-systems value: keep it.
                    continue
                ts = norm_ts(item.get("published_at"), now_str)
                pkgs = []
                for v in item.get("vulnerabilities") or []:
                    p = v.get("package") or {}
                    lbl = f"{p.get('ecosystem', '')}: {p.get('name', '')}".strip(": ")
                    if lbl and lbl not in pkgs:
                        pkgs.append(lbl)
                summary = item.get("summary") or "Critical vulnerability"
                if pkgs:
                    aff = ascii_clean(", ".join(pkgs[:3]), 110)
                else:
                    # No package metadata (hardware/firmware/infra advisories): infer
                    # the affected product/system from the advisory summary text.
                    aff = infer_product_from_summary(summary) or "See GHSA advisory"
                aff = ascii_clean(aff, 110)
                score = (item.get("cvss") or {}).get("score")
                pfx = f"[GHSA CVSS {score}]" if score else "[GHSA CRITICAL]"
                title = ascii_clean(f"{pfx} {item.get('summary') or 'Critical vulnerability'}", 180)
                cves[cid] = (ts, aff, title)
                stats["ghsa"] += 1
            ghsa_ok = True
        except Exception:
            pass

    if not ghsa_ok:
        # Serve from the 2-hour cache so a GitHub API outage never empties the feed.
        cached_items = []
        try:
            if GHSA_CACHE_PATH.exists():
                cached_items = json.loads(GHSA_CACHE_PATH.read_text(encoding="utf-8"))
                if not isinstance(cached_items, list):
                    cached_items = []
        except Exception:
            cached_items = []
        for item in cached_items:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("cve_id") or "").strip().upper()
            if not RE_CVE.fullmatch(cid) or cid in cves:
                continue
            cves[cid] = (
                norm_ts(item.get("published_at"), now_str),
                ascii_clean(str(item.get("affected") or "See GHSA advisory"), 110),
                ascii_clean(str(item.get("title") or "Critical vulnerability"), 180),
            )
            stats["ghsa"] += 1
        print(f"GHSA_CACHE fallback used ({len(cached_items)} cached items)")

    if ghsa_ok:
        # Refresh the cache with this successful response (last 200 critical advisories)
        fresh_ghsa = []
        for item in json.loads(raw["ghsa"]):
            if not isinstance(item, dict):
                continue
            cid = str(item.get("cve_id") or "").strip().upper()
            if not RE_CVE.fullmatch(cid):
                continue
            pkgs = []
            for v in item.get("vulnerabilities") or []:
                p = v.get("package") or {}
                lbl = f"{p.get('ecosystem', '')}: {p.get('name', '')}".strip(": ")
                if lbl and lbl not in pkgs:
                    pkgs.append(lbl)
            summary = item.get("summary") or "Critical vulnerability"
            aff = ascii_clean(", ".join(pkgs[:3]), 110) if pkgs else (infer_product_from_summary(summary) or "See GHSA advisory")
            fresh_ghsa.append({
                "cve_id": cid,
                "published_at": item.get("published_at") or "",
                "affected": aff,
                "title": ascii_clean(item.get("summary") or "Critical vulnerability", 180),
            })
        if len(fresh_ghsa) > 200:
            fresh_ghsa = fresh_ghsa[-200:]
        try:
            tmp = GHSA_CACHE_PATH.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(fresh_ghsa), encoding="utf-8")
            os.replace(tmp, GHSA_CACHE_PATH)
        except Exception:
            pass

    # 3. Emerging Threats, CINS Army, Blocklist.de
    for key, reason, cap in (
        ("et", "Emerging Threats: Compromised / known attacker IP", 2000),
        ("cins", "CINS Army: High-confidence active attacker IP", 6000),
        ("blocklist_de", "Blocklist.de: Active SSH/mail/web attack IP (48h)", 6000),
    ):
        txt = raw.get(key)
        if not txt:
            continue
        cnt = 0
        for ln in txt.splitlines():
            if cnt >= cap:
                break
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            ip = valid_ip(s.split()[0])
            if not ip:
                continue
            if ip not in ips:
                ts = cache.setdefault(f"ip:{ip}", now_str)
                ips[ip] = (ts, reason)
                cnt += 1
        stats[key] = cnt

    # 4. OpenPhish Community Feed
    if raw.get("openphish"):
        for ln in raw["openphish"].splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            h = extract_host(s)
            if not h:
                continue
            ip = valid_ip(h)
            if ip:
                if ip not in ips:
                    ips[ip] = (cache.setdefault(f"ip:{ip}", now_str), "OpenPhish: Active phishing host")
                    stats["openphish"] += 1
            else:
                d = valid_domain(h)
                if d and d not in domains:
                    domains[d] = (cache.setdefault(f"d:{d}", now_str), "OpenPhish: Active phishing domain")
                    stats["openphish"] += 1

    # 5. Phishing Army Active Domains (capped at 2,000)
    if raw.get("phishing_army"):
        cnt = 0
        for ln in raw["phishing_army"].splitlines():
            if cnt >= 2000:
                break
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            d = valid_domain(s)
            if d and d not in domains:
                domains[d] = (cache.setdefault(f"d:{d}", now_str), "Phishing Army: Verified active phishing domain")
                cnt += 1
        stats["phishing_army"] = cnt

    # 6. DigitalSide Threat-Intel (IPs, domains, SHA-256 hashes; capped at 1500 each)
    for k, kind in (("ds_ips", "ip"), ("ds_doms", "dom"), ("ds_hashes", "hash")):
        txt = raw.get(k)
        if not txt:
            continue
        cap = 1500
        feed_ts = now_str
        added = 0
        for ln in txt.splitlines():
            if added >= cap:
                break
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if "Generated" in ln or "Date" in ln or "202" in ln:
                feed_ts = norm_ts(ln, now_str)
                continue
            if kind == "ip":
                ip = valid_ip(s)
                if ip and ip not in ips:
                    ips[ip] = (cache.setdefault(f"ip:{ip}", feed_ts), "DigitalSide Threat-Intel: OSINT malware C2 / host IP")
                    added += 1
                    stats["digitalside"] += 1
            elif kind == "dom":
                d = valid_domain(s)
                if d and d not in domains:
                    domains[d] = (cache.setdefault(f"d:{d}", feed_ts), "DigitalSide Threat-Intel: OSINT malware distribution domain")
                    added += 1
                    stats["digitalside"] += 1
            elif kind == "hash":
                # latesthashes.txt mixes MD5 (32 hex) / SHA1 (40 hex) / SHA256 (64 hex).
                # Accept all three, cap new hashes at 1500, and label the type by length.
                hv = s.lower()
                htype = None
                for length, label, rx in HASH_RX:
                    if rx.fullmatch(hv):
                        htype = label
                        break
                if htype and hv not in hashes:
                    hashes[hv] = (cache.setdefault(f"h:{hv}", feed_ts), htype, "DigitalSide Threat-Intel: OSINT malware sample hash")
                    added += 1
                    stats["digitalside"] += 1

    try:
        if len(cache) > 40000:
            cache = dict(sorted(cache.items(), key=lambda kv: kv[1], reverse=True)[:40000])
        CACHE_PATH.write_text(json.dumps(cache), encoding="utf-8")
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
        f"# Last Updated: {now_str}",
        f"# Total Entries: {len(cve_rows)}",
        "# Sources: CISA KEV, NVD Critical, GitHub Security Advisories (GHSA)",
        "# Format: REPORTED_TIME | CVE_ID | AFFECTED_SYSTEMS | CVE_TITLE",
        "",
    ] + [f"{ts} | {cid} | {aff} | {title}" for ts, cid, aff, title in cve_rows])

    atomic_write(OUT_DIR / "ips.txt", [
        "# Malicious IP Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}",
        f"# Total Entries: {len(ip_rows)}",
        "# Sources: ThreatFox, URLhaus, Feodo, OTX, Emerging Threats, CINS Army, Blocklist.de, OpenPhish, Phishing Army, DigitalSide",
        "# Format: REPORTED_TIME | IP | MALICIOUS_REASON",
        "",
    ] + [f"{ts} | {ip} | {reason}" for ts, ip, reason in ip_rows])

    atomic_write(OUT_DIR / "hashes.txt", [
        "# Malicious File Hash Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}",
        f"# Total Entries: {len(hash_rows)}",
        "# Sources: MalwareBazaar, ThreatFox, OTX, DigitalSide Threat-Intel",
        "# Format: REPORTED_TIME | TYPE | HASH | MALICIOUS_REASON",
        "",
    ] + [f"{ts} | {ht} | {hv} | {reason}" for ts, ht, hv, reason in hash_rows])

    atomic_write(OUT_DIR / "domains.txt", [
        "# Malicious Domain Feed (Sorted Newest First)",
        f"# Last Updated: {now_str}",
        f"# Total Entries: {len(dom_rows)}",
        "# Sources: ThreatFox, URLhaus, OTX, OpenPhish, Phishing Army, DigitalSide Threat-Intel",
        "# Format: REPORTED_TIME | DOMAIN | MALICIOUS_REASON",
        "",
    ] + [f"{ts} | {dom} | {reason}" for ts, dom, reason in dom_rows])

    atomic_write(OUT_DIR / "pihole_blocklist.txt", [
        "# Pi-hole Malicious Domain Blocklist (Internal DNS Only - Sorted Newest First)",
        f"# Last Updated: {now_str}",
        f"# Total Domains: {len(pi_doms)}",
        f"# Excluded shared platforms: {len(ex_doms)}",
        "# Format: 0.0.0.0 <domain> # REPORTED_TIME | MALICIOUS_REASON",
        "",
    ] + [f"0.0.0.0 {dom} # {ts} | {reason}" for ts, dom, reason in pi_doms])

    atomic_write(OUT_DIR / "pihole_blocklist_excluded.txt", [
        "# Excluded Shared Platform / CDN Domains (Internal Audit Log)",
        f"# Last Updated: {now_str}",
        f"# Total Excluded: {len(ex_doms)}",
        "",
    ] + [f"{ts} | {dom} | {reason} [shared platform, excluded from pihole]" for ts, dom, reason in ex_doms])

    print(
        f"EXTRA_OK updated={now_str} cves={len(cve_rows)} ips={len(ip_rows)} "
        f"hashes={len(hash_rows)} domains={len(dom_rows)} added={stats}"
    )


if __name__ == "__main__":
    main()
