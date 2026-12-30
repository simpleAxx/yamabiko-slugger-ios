#!/usr/bin/env bash
# Block committing sensitive values: Tailscale/Mesh IPs, panel domain, tokens.
# Install: ln -s ../../scripts/pre-commit-sensitive.sh .git/hooks/pre-commit
set -euo pipefail
files=$(git diff --cached --name-only --diff-filter=ACM)
[ -z "$files" ] && exit 0
patterns='100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+|serve-sub\.999330\.xyz|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|Bearer [A-Za-z0-9._-]{24,}'
hits=""
for f in $files; do
  case "$f" in scripts/pre-commit-sensitive.sh|.github/workflows/*) continue;; esac
  if git diff --cached -U0 -- "$f" | grep "^+" | grep -v "^+++" | grep -nE "$patterns" >/dev/null; then hits="$hits $f"; fi
done
if [ -n "$hits" ]; then echo "pre-commit: sensitive pattern in:$hits" >&2; exit 1; fi
