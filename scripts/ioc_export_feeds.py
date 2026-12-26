#!/usr/bin/env python3
"""Export machine-readable Threat Intelligence feeds (JSON, CSV, STIX 2.1, EDL/EDR).

Reads enriched ASCII feeds from /root/.nanobot/workspace/ioc/pihole/ and writes:
- feeds/summary.json
- feeds/cves.json, feeds/cves.csv (with FIRST.org EPSS enrichment for newest 200 CVEs)
- feeds/ips.json, feeds/ips.csv, feeds/ips_edl.txt
- feeds/hashes.json, feeds/hashes.csv, feeds/hashes_sha256.txt, feeds/hashes_md5.txt
- feeds/domains.json, feeds/domains.csv, feeds/domains_plain.txt
- feeds/stix2.json (STIX 2.1 bundle)
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import tempfile
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

OUT_DIR = Path("/root/.nanobot/workspace/ioc/pihole")
FEEDS_DIR = OUT_DIR / "feeds"
STIX_NS = uuid.UUID("7f3b5c42-9c8a-4e21-8b7d-2f4c1a8e5d90")
RE_CVSS = re.compile(r"CVSS\s+([0-9]+(?:\.[0-9]+)?)", re.I)
RE_TAGS = re.compile(r"\[tags:\s*([^\]]+)\]", re.I)

# Exact-match allowlist of shared / legit hosting platforms that must never be
# reported as malicious domains. Matched on the EXACT domain only, so attacker
# subdomains (e.g. evil.github.io, *.workers.dev, *.duckdns.org) are NOT
# filtered. Applied to every public domain output (domains.json/.csv/.txt,
# stix2.json) and used to drop the pihole_excluded field.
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


def ts_to_iso(ts: str) -> str:
    m = re.search(r"(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}:\d{2}))?", ts)
    if not m:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return f"{m.group(1)}T{m.group(2) or '00:00:00'}.000Z"


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=path.suffix or ".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            if not text.endswith("\n"):
                f.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    atomic_write(path, buf.getvalue())


# Priority summary of top-priority CVEs
def cvss_or_zero(cvss) -> float:
    return float(cvss) if isinstance(cvss, (int, float)) else 0.0


def score_cve(c: dict) -> None:
    """Add priority_score (0-100) and priority_tier to a CVE dict.

    RBVM / SSVC-inspired model: weights active exploitation, technical severity/impact,
    FIRST.org EPSS exploit probability, and recency velocity (capped at 100).
    """
    title = c.get("title") or ""
    ttl = title.lower()
    kev = bool(c.get("cisa_kev"))
    s = 0

    # 1. Active Exploitation
    if kev:
        s += 40  # covers both CISA KEV and VulnCheck KEV
    if c.get("known_ransomware"):
        s += 15
    if re.search(r"\(\d+\s+exploits?\)", title, re.I):
        s += 10

    # 2. Technical Severity / Impact
    cvss = cvss_or_zero(c.get("cvss"))
    if cvss:
        if cvss >= 9.8:
            s += 35
        elif cvss >= 9.0:
            s += 30
        elif cvss >= 7.0:
            s += 20
        elif cvss >= 4.0:
            s += 10
    elif "[GHSA CRITICAL]" in title or "[NVD CRITICAL]" in title:
        s += 30
    elif kev:
        high_impact = re.search(
            r"remote code execution|\brce\b|command injection|code injection|"
            r"authentication bypass|auth bypass|sql injection|privilege escalation|"
            r"memory corruption|use-after-free|buffer overflow|deserialization|"
            r"arbitrary file|sandbox escape|zero-click|unauthenticated",
            ttl,
        )
        s += 25 if high_impact else 15  # baseline KEV impact

    # 3. Exploit Probability (FIRST.org EPSS)
    epss = c.get("epss")
    if isinstance(epss, (int, float)):
        if epss >= 0.50:
            s += 20
        elif epss >= 0.20:
            s += 15
        elif epss >= 0.05:
            s += 10
        elif epss >= 0.01:
            s += 5

    # 4. Recency Velocity (reported_time_iso vs now UTC)
    rec = c.get("reported_time_iso")
    if rec:
        try:
            age_days = (datetime.now(timezone.utc) - datetime.fromisoformat(rec.replace("Z", "+00:00"))).total_seconds() / 86400
            if age_days <= 14:
                s += 10
            elif age_days <= 45:
                s += 5
        except Exception:
            pass

    c["priority_score"] = min(100, s)
    if c["priority_score"] >= 65:
        c["priority_tier"] = "CRITICAL"
    elif c["priority_score"] >= 40:
        c["priority_tier"] = "HIGH"
    else:
        c["priority_tier"] = "MEDIUM"


def kev_flag(c: dict) -> bool:
    """Clean CISA KEV flag plus 'kev' covering VulnCheck KEV (backward compatible)."""
    return bool(c.get("cisa_kev")) or c.get("source") == "VulnCheck KEV"


HIGH_RSS_SOURCES = {"Feodo Tracker", "OpenPhish", "Phishing Army", "DigitalSide Threat-Intel"}
HIGH_MALWARE_SOURCES = {"ThreatFox", "URLhaus", "MalwareBazaar"}
MEDIUM_SOURCES = {
    "AlienVault OTX", "ThreatFox", "URLhaus", "MalwareBazaar", "Emerging Threats",
    "CINS Army", "Blocklist.de",
    "Spamhaus XBL", "VirusTotal",
}
HIGH_CTI_SOURCES = {
    "AbuseIPDB", "CrowdSec CTI", "Maltiverse", "Hybrid Analysis", "Pulsedive",
}


def extract_conf(reason: str) -> float:
    m = re.search(r"conf\s*([0-9]+)\s*%", reason, re.I)
    return float(m.group(1)) if m else 0.0


def confidence_tier_for(source: str, reason: str) -> str:
    s = (source or "").strip()
    if s in HIGH_RSS_SOURCES:
        return "HIGH"
    if s in HIGH_CTI_SOURCES:
        return "HIGH"
    if s == "ThreatFox":
        if extract_conf(reason) >= 75 or not re.match(r"Unknown malware", reason, re.I):
            return "HIGH"
        return "MEDIUM"
    if s == "URLhaus":
        return "HIGH" if "(online)" in reason else "MEDIUM"
    if s == "MalwareBazaar":
        return "LOW" if "Unclassified" in reason else "HIGH"
    if s in MEDIUM_SOURCES:
        return "MEDIUM"
    return "LOW"


def apply_confidence(rows: list[dict]) -> None:
    for r in rows:
        r["confidence_tier"] = confidence_tier_for(r.get("source", ""), r.get("reason", ""))


def priority_summary(cves: list[dict], ips: list[dict], hashes: list[dict], domains: list[dict]) -> dict:
    return {
        "cves_critical": sum(1 for c in cves if c["priority_tier"] == "CRITICAL"),
        "cves_high": sum(1 for c in cves if c["priority_tier"] == "HIGH"),
        "cves_medium": sum(1 for c in cves if c["priority_tier"] == "MEDIUM"),
        "cves_kev": sum(1 for c in cves if c.get("cisa_kev")),
        "cves_ransomware": sum(1 for c in cves if c.get("known_ransomware")),
        "ips_high": sum(1 for r in ips if r.get("confidence_tier") == "HIGH"),
        "hashes_high": sum(1 for r in hashes if r.get("confidence_tier") == "HIGH"),
        "domains_high": sum(1 for r in domains if r.get("confidence_tier") == "HIGH"),
    }


def extract_meta(reason: str) -> tuple[str, list[str]]:
    src = reason.split(":", 1)[0].strip() if ":" in reason else "IOC Feed"
    m = RE_TAGS.search(reason)
    tags = [t.strip() for t in m.group(1).split(",") if t.strip()] if m else []
    return src, tags


def read_pipe_rows(path: Path) -> list[list[str]]:
    if not path.exists():
        return []
    out = []
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        out.append([c.strip() for c in s.split("|")])
    return out


def fetch_epss(cve_ids: list[str]) -> dict[str, tuple[float, float]]:
    res: dict[str, tuple[float, float]] = {}
    for i in range(0, min(len(cve_ids), 500), 100):
        batch = ",".join(cve_ids[i : i + 100])
        req = urllib.request.Request(f"https://api.first.org/data/v1/epss?cve={batch}", headers={"User-Agent": "nanobot-ioc/3.0"})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            for item in data.get("data", []):
                res[str(item["cve"]).upper()] = (round(float(item["epss"]), 5), round(float(item["percentile"]), 4))
        except Exception:
            pass
    return res


def main() -> None:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    excluded_set = {r[1].lower() for r in read_pipe_rows(OUT_DIR / "pihole_blocklist_excluded.txt") if len(r) >= 2}

    # 1. CVEs
    cves = []
    for cols in read_pipe_rows(OUT_DIR / "critical_cves.txt"):
        if len(cols) < 4:
            continue
        ts, cid, affected, title = cols[0], cols[1].upper(), cols[2], " | ".join(cols[3:])
        m_cvss = RE_CVSS.search(title)
        cves.append({
            "reported_time": ts,
            "reported_time_iso": ts_to_iso(ts),
            "cve_id": cid,
            "affected_systems": affected,
            "title": title,
            "source": "GHSA" if "[GHSA" in title else ("CISA KEV" if "[CISA KEV" in title else ("VulnCheck KEV" if "[VulnCheck KEV" in title else "NVD")),
            "cisa_kev": "[CISA KEV" in title or "[VulnCheck KEV" in title,
            "known_ransomware": "Ransomware" in title,
            "cvss": float(m_cvss.group(1)) if m_cvss else None,
            "epss": None,
            "epss_percentile": None,
            "kev": False,
        })
    epss_map = fetch_epss([c["cve_id"] for c in cves])
    for c in cves:
        if c["cve_id"] in epss_map:
            c["epss"], c["epss_percentile"] = epss_map[c["cve_id"]]
        c["kev"] = kev_flag(c)
        score_cve(c)

    # 2. IPs
    ips = []
    for cols in read_pipe_rows(OUT_DIR / "ips.txt"):
        if len(cols) < 3:
            continue
        ts, ip, reason = cols[0], cols[1], " | ".join(cols[2:])
        # Belt-and-suspenders: drop any row sourced from legacy local IOC files
        # or Static Pool placeholders.
        if "local ioc" in reason.lower() or "static pool" in reason.lower():
            continue
        src, tags = extract_meta(reason)
        ips.append({"reported_time": ts, "reported_time_iso": ts_to_iso(ts), "ip": ip, "source": src, "reason": reason, "tags": tags})

    # 3. Hashes
    hashes = []
    for cols in read_pipe_rows(OUT_DIR / "hashes.txt"):
        if len(cols) < 4:
            continue
        ts, htype, hv, reason = cols[0], cols[1].upper(), cols[2].lower(), " | ".join(cols[3:])
        # Belt-and-suspenders: drop any row sourced from legacy local IOC files
        # or Static Pool placeholders.
        if "local ioc" in reason.lower() or "static pool" in reason.lower():
            continue
        src, tags = extract_meta(reason)
        hashes.append({"reported_time": ts, "reported_time_iso": ts_to_iso(ts), "hash_type": htype, "hash": hv, "source": src, "reason": reason, "tags": tags})

    # 4. Domains
    domains = []
    excluded_shared: set[str] = set()
    for cols in read_pipe_rows(OUT_DIR / "domains.txt"):
        if len(cols) < 3:
            continue
        ts, dom, reason = cols[0], cols[1].lower(), " | ".join(cols[2:])
        # Belt-and-suspenders: drop any row sourced from legacy local IOC files
        # or Static Pool placeholders.
        if "local ioc" in reason.lower() or "static pool" in reason.lower():
            continue
        # Exact-match shared platform filter: dropped BEFORE writing any output,
        # and attacker subdomains are NOT caught by the exact-match rule.
        if dom in SHARED_CDN_SAFELIST:
            excluded_shared.add(dom)
            continue
        src, tags = extract_meta(reason)
        domains.append({
            "reported_time": ts,
            "reported_time_iso": ts_to_iso(ts),
            "domain": dom,
            "source": src,
            "reason": reason,
            "tags": tags,
        })

    # 5. IOC confidence tiers for IPs / hashes / domains
    apply_confidence(ips)
    apply_confidence(hashes)
    apply_confidence(domains)

    # Write JSON
    atomic_write(FEEDS_DIR / "cves.json", json.dumps({"updated_utc": now_iso, "count": len(cves), "items": cves}, indent=2))
    atomic_write(FEEDS_DIR / "ips.json", json.dumps({"updated_utc": now_iso, "count": len(ips), "items": ips}, indent=2))
    atomic_write(FEEDS_DIR / "hashes.json", json.dumps({"updated_utc": now_iso, "count": len(hashes), "items": hashes}, indent=2))
    atomic_write(FEEDS_DIR / "domains.json", json.dumps({"updated_utc": now_iso, "count": len(domains), "items": domains}, indent=2))

    # Write CSV
    write_csv(FEEDS_DIR / "cves.csv", ["reported_time_iso", "cve_id", "priority_score", "priority_tier", "cvss", "epss", "epss_percentile", "cisa_kev", "known_ransomware", "affected_systems", "title", "source"], cves)
    write_csv(FEEDS_DIR / "ips.csv", ["reported_time_iso", "ip", "confidence_tier", "source", "reason", "tags"], [{**r, "tags": ";".join(r["tags"])} for r in ips])
    write_csv(FEEDS_DIR / "hashes.csv", ["reported_time_iso", "hash_type", "hash", "confidence_tier", "source", "reason", "tags"], [{**r, "tags": ";".join(r["tags"])} for r in hashes])
    write_csv(FEEDS_DIR / "domains.csv", ["reported_time_iso", "domain", "confidence_tier", "source", "reason", "tags"], [{**r, "tags": ";".join(r["tags"])} for r in domains])

    # Top 100 CVEs by (priority_score, reported_time_iso) desc
    top_cves = sorted(cves, key=lambda c: (c["priority_score"], c["reported_time_iso"]), reverse=True)[:100]
    atomic_write(FEEDS_DIR / "cves_top_priority.json", json.dumps({"updated_utc": now_iso, "count": len(top_cves), "items": top_cves}, indent=2))

    # Write plain Firewall / EDL / EDR lists (already shared-platform filtered)
    atomic_write(FEEDS_DIR / "ips_edl.txt", "\n".join(r["ip"] for r in ips))
    atomic_write(FEEDS_DIR / "domains_plain.txt", "\n".join(r["domain"] for r in domains))
    atomic_write(FEEDS_DIR / "hashes_sha256.txt", "\n".join(r["hash"] for r in hashes if r["hash_type"] == "SHA256"))
    atomic_write(FEEDS_DIR / "hashes_md5.txt", "\n".join(r["hash"] for r in hashes if r["hash_type"] == "MD5"))

    # Write STIX 2.1 bundle (newest 500 per category)
    ident_id = f"identity--{uuid.uuid5(STIX_NS, 'producer:sandy-cti')}"
    objs = [{"type": "identity", "spec_version": "2.1", "id": ident_id, "created": "2026-01-01T00:00:00.000Z", "modified": now_iso, "name": "Sandy Automated Threat Intelligence Feed", "identity_class": "system"}]
    for c in cves[:500]:
        objs.append({"type": "vulnerability", "spec_version": "2.1", "id": f"vulnerability--{uuid.uuid5(STIX_NS, c['cve_id'])}", "created_by_ref": ident_id, "created": c["reported_time_iso"], "modified": c["reported_time_iso"], "name": c["cve_id"], "description": f"Affected: {c['affected_systems']} | {c['title']}", "external_references": [{"source_name": "cve", "external_id": c["cve_id"], "url": f"https://nvd.nist.gov/vuln/detail/{c['cve_id']}"}], "x_affected_systems": c["affected_systems"], "x_cisa_kev": c["cisa_kev"], "x_cvss": c["cvss"], "x_epss": c["epss"]})
    for r in ips[:500]:
        st = "ipv6-addr" if ipaddress.ip_address(r["ip"]).version == 6 else "ipv4-addr"
        objs.append({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(STIX_NS, 'ip:' + r['ip'])}", "created_by_ref": ident_id, "created": r["reported_time_iso"], "modified": r["reported_time_iso"], "name": f"Malicious IP {r['ip']}", "description": r["reason"], "indicator_types": ["malicious-activity"], "pattern_type": "stix", "pattern": f"[{st}:value = '{r['ip']}']", "valid_from": r["reported_time_iso"], "labels": r["tags"] or [r["source"]]})
    for r in domains[:500]:
        objs.append({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(STIX_NS, 'dom:' + r['domain'])}", "created_by_ref": ident_id, "created": r["reported_time_iso"], "modified": r["reported_time_iso"], "name": f"Malicious Domain {r['domain']}", "description": r["reason"], "indicator_types": ["malicious-activity"], "pattern_type": "stix", "pattern": f"[domain-name:value = '{r['domain']}']", "valid_from": r["reported_time_iso"], "labels": r["tags"] or [r["source"]]})
    hmap = {"SHA256": "'SHA-256'", "SHA1": "'SHA-1'", "MD5": "MD5"}
    for r in hashes[:500]:
        hkey = hmap.get(r["hash_type"], "'SHA-256'")
        objs.append({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(STIX_NS, 'hash:' + r['hash'])}", "created_by_ref": ident_id, "created": r["reported_time_iso"], "modified": r["reported_time_iso"], "name": f"Malicious {r['hash_type']} {r['hash'][:16]}", "description": r["reason"], "indicator_types": ["malicious-activity"], "pattern_type": "stix", "pattern": f"[file:hashes.{hkey} = '{r['hash']}']", "valid_from": r["reported_time_iso"], "labels": r["tags"] or [r["source"]]})
    stix = {"type": "bundle", "id": f"bundle--{uuid.uuid5(STIX_NS, 'bundle:' + now_iso)}", "objects": objs}
    atomic_write(FEEDS_DIR / "stix2.json", json.dumps(stix, indent=2))

    # Write summary.json
    summary = {
        "name": "Automated Threat Intelligence & IOC Feed",
        "schema_version": "3.0",
        "status": "ok",
        "updated_utc": now_iso,
        "counts": {
            "cves": len(cves),
            "cves_epss_enriched": len(epss_map),
            "cves_critical": sum(1 for c in cves if c["priority_tier"] == "CRITICAL"),
            "cves_high": sum(1 for c in cves if c["priority_tier"] == "HIGH"),
            "cves_medium": sum(1 for c in cves if c["priority_tier"] == "MEDIUM"),
            "ips": len(ips),
            "hashes": len(hashes),
            "hashes_sha256": sum(1 for r in hashes if r["hash_type"] == "SHA256"),
            "hashes_md5": sum(1 for r in hashes if r["hash_type"] == "MD5"),
            "domains_total": len(domains),
            "domains_pihole": len(domains),
            "domains_excluded_shared": len(excluded_shared),
            "stix2_objects": len(objs),
        },
        "priority_summary": priority_summary(cves, ips, hashes, domains),
        "endpoints": {
            "json": ["/feeds/summary.json", "/feeds/cves.json", "/feeds/ips.json", "/feeds/hashes.json", "/feeds/domains.json", "/feeds/cves_top_priority.json"],
        "stix2": "/feeds/stix2.json",
        "csv": ["/feeds/cves.csv", "/feeds/ips.csv", "/feeds/hashes.csv", "/feeds/domains.csv"],
        "firewall_edr_plain": ["/feeds/ips_edl.txt", "/feeds/domains_plain.txt", "/feeds/hashes_sha256.txt", "/feeds/hashes_md5.txt"],
            "human_readable": ["/critical_cves.txt", "/ips.txt", "/hashes.txt", "/domains.txt", "/pihole_blocklist.txt", "/pihole_blocklist_excluded.txt"],
        },
    }
    atomic_write(FEEDS_DIR / "summary.json", json.dumps(summary, indent=2))
    print(f"EXPORT_OK updated={now_iso} cves={len(cves)} epss={len(epss_map)} ips={len(ips)} hashes={len(hashes)} domains={len(domains)} stix_objs={len(objs)}")


if __name__ == "__main__":
    main()
