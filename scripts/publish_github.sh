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

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCS_DIR="${DOCS_DIR:-$REPO_DIR/docs}"
# Local feed source. Override with SRC_DIR if your feed lives elsewhere.
SRC_DIR="${SRC_DIR:-$(cd "$REPO_DIR/.." && pwd)/ioc/pihole}"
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
cp -f "$SRC_DIR"/*.txt "$DOCS_DIR"/ 2>/dev/null || true
cp -f "$SRC_DIR"/feeds/* "$DOCS_DIR/feeds"/ 2>/dev/null || true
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
