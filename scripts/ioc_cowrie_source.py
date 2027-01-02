#!/usr/bin/env python3
"""Extract validated Threat Intelligence IOCs from Cowrie honeypot logs
and merge them into /root/.nanobot/workspace/ioc/pihole/*.txt (7-day TTL).

Safety guardrails:
- Only globally routable public IPs (excludes RFC1918/loopback/WireGuard/own VPS IPs).
- Optional extra allowlist: /opt/cowrie/etc/allowlist_ips.txt (one IP/CIDR per line).
- Reuses SHARED_CDN_SAFELIST from ioc_export_feeds.py so legitimate platforms
  are never added to domains.txt or pihole_blocklist.txt.
- IP threshold: >=3 failed logins OR any login.success / command.input / file_download / file_upload.
- Expired Cowrie entries (>7 days) are pruned on each run; non-Cowrie entries are preserved verbatim.
"""
from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import os
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
COWRIE_LOG_DIR = Path(os.environ.get("COWRIE_LOG_DIR", "/opt/cowrie/var/log/cowrie"))
ALLOWLIST_FILE = Path(os.environ.get("COWRIE_ALLOWLIST", "/opt/cowrie/etc/allowlist_ips.txt"))
OUT_DIR = Path(os.environ.get("IOC_PIHOLE_DIR", "/var/lib/threat-intel-feed"))
FEEDS_DIR = OUT_DIR / "feeds"
TTL_DAYS = int(os.environ.get("COWRIE_TTL_DAYS", "7"))
MIN_FAILED_LOGINS = int(os.environ.get("COWRIE_MIN_FAILED", "3"))

OWN_NETS = [
    ipaddress.ip_network(x.strip(), strict=False)
    for x in os.environ.get("COWRIE_OWN_IPS", "").split(",")
    if x.strip()
]

RE_URL = re.compile(r"https?://[^\s'\";|<>()]+", re.I)
RE_SHA256 = re.compile(r"^[0-9a-f]{64}$", re.I)
RE_DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)


def load_cdn_safelist() -> set[str]:
    try:
        sys.path.insert(0, str(SCRIPT_DIR))
        import ioc_export_feeds  # type: ignore
        return {d.lower().strip() for d in getattr(ioc_export_feeds, "SHARED_CDN_SAFELIST", set())}
    except Exception:
        return {
            "github.com", "raw.githubusercontent.com", "google.com", "googleapis.com",
            "gstatic.com", "cloudflare.com", "amazon.com", "microsoft.com",
            "pypi.org", "npmjs.org", "archive.ubuntu.com", "deb.debian.org",
        }


def load_allowlist_nets() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = list(OWN_NETS)
    if ALLOWLIST_FILE.is_file():
        for line in ALLOWLIST_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                nets.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                continue
    return nets


def is_public_non_own_ip(raw_ip: str, allow_nets: list) -> bool:
    try:
        ip = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return False
    if not ip.is_global:
        return False
    return not any(ip in net for net in allow_nets)


def parse_ts(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        m = re.search(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", raw)
        if m:
            return datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return None


def fmt_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def iter_cowrie_events(log_dir: Path, cutoff: datetime):
    if not log_dir.is_dir():
        return
    files = sorted(log_dir.glob("cowrie.json*"))
    for path in files:
        if not path.is_file():
            continue
        opener = gzip.open if path.suffix == ".gz" else open
        try:
            with opener(path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    ts = parse_ts(ev.get("timestamp"))
                    if ts is None or ts < cutoff:
                        continue
                    yield ts, ev
        except OSError:
            continue


def extract_domain(url: str, safelist: set[str]) -> str | None:
    try:
        host = (urlparse(url).hostname or "").strip().lower().rstrip(".")
    except Exception:
        return None
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return None  # skip raw IP URLs
    except ValueError:
        pass
    if host in safelist or not RE_DOMAIN.match(host):
        return None
    return host


def collect_cowrie_iocs(log_dir: Path, now: datetime, ttl_days: int, allow_nets: list, safelist: set[str]):
    cutoff = now - timedelta(days=ttl_days)
    ip_info: dict[str, dict] = defaultdict(lambda: {"last_ts": cutoff, "failed": 0, "success": 0, "cmd": 0, "dl": 0, "ul": 0})
    dom_info: dict[str, dict] = {}
    hash_info: dict[str, dict] = {}
    top_users: Counter[str] = Counter()
    top_cmds: Counter[str] = Counter()
    total_events = 0

    for ts, ev in iter_cowrie_events(log_dir, cutoff):
        total_events += 1
        eid = str(ev.get("eventid") or "")
        src_ip = str(ev.get("src_ip") or "").strip()

        if src_ip and is_public_non_own_ip(src_ip, allow_nets):
            rec = ip_info[src_ip]
            if ts > rec["last_ts"]:
                rec["last_ts"] = ts
            if eid == "cowrie.login.failed":
                rec["failed"] += 1
                if ev.get("username"):
                    top_users[str(ev["username"])] += 1
            elif eid == "cowrie.login.success":
                rec["success"] += 1
                if ev.get("username"):
                    top_users[str(ev["username"])] += 1
            elif eid == "cowrie.command.input":
                rec["cmd"] += 1
                cmd = str(ev.get("input") or "").strip()
                if cmd:
                    top_cmds[cmd[:120]] += 1
            elif eid == "cowrie.session.file_download":
                rec["dl"] += 1
            elif eid == "cowrie.session.file_upload":
                rec["ul"] += 1

        urls: list[str] = []
        if eid == "cowrie.session.file_download" and ev.get("url"):
            urls.append(str(ev["url"]))
        elif eid == "cowrie.command.input" and ev.get("input"):
            urls.extend(RE_URL.findall(str(ev["input"])))

        for u in urls:
            dom = extract_domain(u, safelist)
            if dom:
                cur = dom_info.get(dom)
                if cur is None or ts > cur["last_ts"]:
                    dom_info[dom] = {"last_ts": ts, "url": u[:180]}

        if eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            sha = str(ev.get("shasum") or "").strip().lower()
            if RE_SHA256.match(sha):
                label = str(ev.get("url") or ev.get("filename") or eid)[:120]
                cur = hash_info.get(sha)
                if cur is None or ts > cur["last_ts"]:
                    hash_info[sha] = {"last_ts": ts, "label": label}

    ips_out: dict[str, tuple[str, str]] = {}
    for ip, r in ip_info.items():
        severe = r["success"] + r["cmd"] + r["dl"] + r["ul"]
        if r["failed"] >= MIN_FAILED_LOGINS or severe > 0:
            parts = []
            if r["failed"]:
                parts.append(f"{r['failed']} failed logins")
            if r["success"]:
                parts.append(f"{r['success']} accepted")
            if r["cmd"]:
                parts.append(f"{r['cmd']} cmds")
            if r["dl"]:
                parts.append(f"{r['dl']} downloads")
            if r["ul"]:
                parts.append(f"{r['ul']} uploads")
            reason = f"Cowrie Honeypot: SSH/Telnet ({', '.join(parts)}) [tags: honeypot, cowrie, ssh]"
            ips_out[ip] = (fmt_ts(r["last_ts"]), reason)

    doms_out: dict[str, tuple[str, str]] = {
        dom: (fmt_ts(r["last_ts"]), "Cowrie Honeypot: Malware payload delivery URL [tags: honeypot, cowrie, payload]")
        for dom, r in dom_info.items()
    }
    hashes_out: dict[str, tuple[str, str]] = {
        sha: (fmt_ts(r["last_ts"]), f"Cowrie Honeypot: Captured payload ({r['label']}) [tags: honeypot, cowrie, payload]")
        for sha, r in hash_info.items()
    }

    summary = {
        "last_updated": fmt_ts(now),
        "ttl_days": ttl_days,
        "min_failed_logins": MIN_FAILED_LOGINS,
        "total_events": total_events,
        "unique_public_ips": len(ip_info),
        "qualified_ips": len(ips_out),
        "domains": len(doms_out),
        "hashes": len(hashes_out),
        "top_usernames": top_users.most_common(10),
        "top_commands": top_cmds.most_common(10),
    }
    return ips_out, doms_out, hashes_out, summary


def atomic_write(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=path.suffix or ".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def merge_pipe_file(path: Path, key_idx: int, new_entries: dict[str, tuple[str, str]],
                    row_fmt, header_title: str, fmt_comment: str, now: datetime, cutoff: datetime) -> int:
    rows: dict[str, tuple[str, str]] = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            cols = [c.strip() for c in s.split("|")]
            if len(cols) <= key_idx:
                continue
            key = cols[key_idx].lower() if key_idx in (1, 2) else cols[key_idx]
            if "Cowrie Honeypot:" in s:
                ts = parse_ts(cols[0])
                if ts is None or ts < cutoff:
                    continue
            rows[key] = (cols[0], s)

    for key, (ts_str, reason) in new_entries.items():
        k = key.lower()
        rows[k] = (ts_str, row_fmt(ts_str, key, reason))

    ordered = sorted(rows.values(), key=lambda x: (x[0], x[1]), reverse=True)
    header = [
        f"# {header_title}",
        f"# Last Updated: {fmt_ts(now)}",
        f"# Total Entries: {len(ordered)}",
        f"# Format: {fmt_comment}",
        "",
    ]
    atomic_write(path, header + [line for _, line in ordered])
    return len(ordered)


def merge_pihole_blocklist(path: Path, new_doms: dict[str, tuple[str, str]], now: datetime, cutoff: datetime) -> int:
    entries: dict[str, tuple[str, str]] = {}
    excluded_note = "# Excluded shared platforms: 0"
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith("# Excluded shared platforms:"):
                excluded_note = s
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 2)
            if len(parts) < 2 or parts[0] != "0.0.0.0":
                continue
            dom = parts[1].lower()
            rest = parts[2] if len(parts) > 2 else ""
            ts_str = rest.lstrip("# ").split("|", 1)[0].strip() if "|" in rest else ""
            if "Cowrie Honeypot:" in s:
                ts = parse_ts(ts_str)
                if ts is None or ts < cutoff:
                    continue
            entries[dom] = (ts_str, s)

    for dom, (ts_str, reason) in new_doms.items():
        entries[dom.lower()] = (ts_str, f"0.0.0.0 {dom} # {ts_str} | {reason}")

    ordered = sorted(entries.values(), key=lambda x: (x[0], x[1]), reverse=True)
    header = [
        "# Pi-hole Malicious Domain Blocklist (Internal DNS Only - Sorted Newest First)",
        f"# Last Updated: {fmt_ts(now)}",
        f"# Total Domains: {len(ordered)}",
        excluded_note,
        "# Format: 0.0.0.0 <domain> # REPORTED_TIME | MALICIOUS_REASON",
        "",
    ]
    atomic_write(path, header + [line for _, line in ordered])
    return len(ordered)


def run_self_test() -> int:
    now = datetime.now(timezone.utc)
    iso = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    sha = "a" * 64
    with tempfile.TemporaryDirectory() as td:
        ld = Path(td)
        events = [
            {"timestamp": iso, "eventid": "cowrie.login.failed", "src_ip": "1.2.3.4", "username": "root"},
            {"timestamp": iso, "eventid": "cowrie.login.failed", "src_ip": "1.2.3.4", "username": "admin"},
            {"timestamp": iso, "eventid": "cowrie.login.failed", "src_ip": "1.2.3.4", "username": "pi"},
            {"timestamp": iso, "eventid": "cowrie.login.failed", "src_ip": "5.6.7.8", "username": "root"},
            {"timestamp": iso, "eventid": "cowrie.login.failed", "src_ip": "5.6.7.8", "username": "root"},
            {"timestamp": iso, "eventid": "cowrie.command.input", "src_ip": "203.0.113.10", "input": "whoami"},
            {"timestamp": iso, "eventid": "cowrie.command.input", "src_ip": "10.0.0.2", "input": "id"},
            {"timestamp": iso, "eventid": "cowrie.session.file_download", "src_ip": "9.10.11.12", "url": "http://evil-drop.example/bot.sh", "shasum": sha},
            {"timestamp": iso, "eventid": "cowrie.command.input", "src_ip": "9.10.11.12", "input": "curl http://github.com/legit/repo"},
        ]
        (ld / "cowrie.json").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        safelist = load_cdn_safelist()
        ips, doms, hashes, summary = collect_cowrie_iocs(ld, now, 7, OWN_NETS, safelist)
        assert "1.2.3.4" in ips, f"expected 1.2.3.4 in {ips}"
        assert "9.10.11.12" in ips, f"expected 9.10.11.12 in {ips}"
        assert "5.6.7.8" not in ips, "below-threshold IP should be excluded"
        assert "203.0.113.10" not in ips and "10.0.0.2" not in ips, "own IPs must be excluded"
        assert "evil-drop.example" in doms, f"expected evil-drop.example in {doms}"
        assert "github.com" not in doms, "safelisted CDN domain must be excluded"
        assert sha in hashes, f"expected sha256 in {hashes}"
        print(f"SELF_TEST_OK summary={json.dumps(summary)}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract Cowrie honeypot IOCs into the Threat Intel pipeline")
    ap.add_argument("--self-test", action="store_true", help="Run unit self-test on synthetic fixture")
    args = ap.parse_args()
    if args.self_test:
        return run_self_test()

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=TTL_DAYS)
    safelist = load_cdn_safelist()
    allow_nets = load_allowlist_nets()
    ips, doms, hashes, summary = collect_cowrie_iocs(COWRIE_LOG_DIR, now, TTL_DAYS, allow_nets, safelist)

    n_ip = merge_pipe_file(
        OUT_DIR / "ips.txt", 1, ips,
        lambda ts, ip, reason: f"{ts} | {ip} | {reason}",
        "Malicious IP Feed (Sorted Newest First)",
        "REPORTED_TIME | IP | MALICIOUS_REASON",
        now, cutoff,
    )
    n_dom = merge_pipe_file(
        OUT_DIR / "domains.txt", 1, doms,
        lambda ts, dom, reason: f"{ts} | {dom} | {reason}",
        "Malicious Domain Feed (Sorted Newest First)",
        "REPORTED_TIME | DOMAIN | MALICIOUS_REASON",
        now, cutoff,
    )
    n_hash = merge_pipe_file(
        OUT_DIR / "hashes.txt", 2, hashes,
        lambda ts, h, reason: f"{ts} | SHA256 | {h} | {reason}",
        "Malicious File Hash Feed (Sorted Newest First)",
        "REPORTED_TIME | TYPE | HASH | MALICIOUS_REASON",
        now, cutoff,
    )
    n_pi = merge_pihole_blocklist(OUT_DIR / "pihole_blocklist.txt", doms, now, cutoff)

    FEEDS_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write(FEEDS_DIR / "cowrie_summary.json", [json.dumps(summary, indent=2)])
    print(
        f"COWRIE_IOC_OK events={summary['total_events']} "
        f"ips_added={len(ips)}/{n_ip} doms_added={len(doms)}/{n_dom} "
        f"hashes_added={len(hashes)}/{n_hash} pihole_total={n_pi}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
