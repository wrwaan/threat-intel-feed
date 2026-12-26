#!/usr/bin/env bash
# publish_github.sh - refresh docs/ from the local IOC feed and push to GitHub.
#
# Usage:
#   ./scripts/publish_github.sh            # sync + commit + push (if origin exists)
#   ./scripts/publish_github.sh --no-push  # sync + commit only
#   ./scripts/publish_github.sh --dry-run  # show what would change
#
# Env overrides:
#   SRC_DIR     (default: ../ioc/pihole relative to this repo's parent)
#   DOCS_DIR    (default: ./docs)
#   GIT_REMOTE  (default: origin)
#   REMOTE_BRANCH (default: main)
set -euo pipefail

# Resolve the git repo: the project containing this script's parent project
# (has .git and docs/), else the CWD repo, else the script's parent dir.
SCRIPT_PARENT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR=""
for d in "$SCRIPT_PARENT" "$SCRIPT_PARENT"/*/; do
  if [ -d "${d}.git" ] && [ -d "${d}docs" ]; then REPO_DIR="${d%/}"; break; fi
done
if [ -z "$REPO_DIR" ]; then
  REPO_DIR="$(git rev-parse --show-toplevel 2>/dev/null)" || REPO_DIR="$SCRIPT_PARENT"
fi
DOCS_DIR="${DOCS_DIR:-$REPO_DIR/docs}"
# Local feed source. Override with SRC_DIR if your feed lives elsewhere.
# Feeds live at <repo-parent>/ioc/pihole (e.g. workspace/ioc/pihole).
WORKSPACE_DIR="$(cd "$REPO_DIR/.." && pwd)"
SRC_DIR="${SRC_DIR:-$WORKSPACE_DIR/ioc/pihole}"
GIT_REMOTE="${GIT_REMOTE:-origin}"
REMOTE_BRANCH="${REMOTE_BRANCH:-main}"
PUSH=1
DRY=0

for arg in "$@"; do
  case "$arg" in
    --no-push) PUSH=0 ;;
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

cd "$REPO_DIR"

echo "[1/4] Syncing $SRC_DIR -> $DOCS_DIR"
if [ ! -d "$SRC_DIR" ]; then
  echo "ERROR: source feed dir not found: $SRC_DIR" >&2
  exit 1
fi
mkdir -p "$DOCS_DIR/feeds"
cp -f "$SRC_DIR"/index.html "$DOCS_DIR"/ 2>/dev/null || true
# Internal-only feeds (never published to GitHub Pages / public repo):
#   pihole_blocklist.txt, pihole_blocklist_excluded.txt  -> stay local in ioc/pihole/
# They are copied out and then removed below, so stale files in docs/ cannot leak.
cp -f "$SRC_DIR"/*.txt "$DOCS_DIR"/ 2>/dev/null || true
# Strip any internal-only blocklists on every sync (also handles stale copies):
rm -f "$DOCS_DIR"/pihole_blocklist*.txt
# Strip any internal-only blocklist URL from the public summary.json so future
# 30-min syncs stay clean. Applied after the feed copy too, since a fresh
# summary.json written by the exporter re-adds those URLs.
strip_summary() {
  [ -f "$DOCS_DIR/feeds/summary.json" ] || return 0
  python3 - "$DOCS_DIR/feeds/summary.json" <<'PYEOF'
import json, os, sys
p = sys.argv[1]
tmp = p + ".tmp"
with open(p, encoding="utf-8") as f:
    d = json.load(f)
ep = d.get("endpoints")
if isinstance(ep, dict):
    ep.pop("human_readable", None)
    for k in list(ep):
        v = ep[k]
        if isinstance(v, list):
            ep[k] = [u for u in v if "pihole_blocklist" not in str(u)]
        elif isinstance(v, str) and "pihole_blocklist" in v:
            ep[k] = None
    d["endpoints"] = ep
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(d, f, indent=2)
os.replace(tmp, p)
PYEOF
}
cp -f "$SRC_DIR"/feeds/* "$DOCS_DIR/feeds"/ 2>/dev/null || true
strip_summary
if [ -f "$DOCS_DIR/feeds/summary.json" ]; then
  python3 - "$DOCS_DIR/feeds/summary.json" <<'PYEOF'
import json, os, sys
p = sys.argv[1]
tmp = p + ".tmp"
with open(p, encoding="utf-8") as f:
    d = json.load(f)
ep = d.get("endpoints")
if isinstance(ep, dict):
    ep.pop("human_readable", None)
    for k in list(ep):
        v = ep[k]
        if isinstance(v, list):
            ep[k] = [u for u in v if "pihole_blocklist" not in str(u)]
        elif isinstance(v, str) and "pihole_blocklist" in v:
            ep[k] = None
    d["endpoints"] = ep
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(d, f, indent=2)
os.replace(tmp, p)
PYEOF
fi
touch "$DOCS_DIR/.nojekyll"

if [ "$DRY" -eq 1 ]; then
  echo "[dry-run] files changed:"
  git status --porcelain
  exit 0
fi

echo "[2/4] Staging changes"
git add -A

if git diff --cached --quiet; then
  echo "No changes to commit."
else
  TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "[3/4] Committing (UTC $TS)"
  git commit -m "Update threat intel feeds - ${TS}" -m "Synced docs/ from local IOC feed via publish_github.sh"
fi

echo "[4/4] Push to $GIT_REMOTE/$REMOTE_BRANCH"
if git remote get-url "$GIT_REMOTE" >/dev/null 2>&1; then
  if [ "$PUSH" -eq 1 ]; then
    git push "$GIT_REMOTE" "$REMOTE_BRANCH"
  else
    echo "Skipping push (--no-push)."
  fi
else
  echo "No '$GIT_REMOTE' remote configured - skipping push (local repo only)."
fi

echo "Done."
