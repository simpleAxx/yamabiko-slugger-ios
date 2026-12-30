#!/usr/bin/env bash
# OTA rollback for tsubasa-panel. Run on panel host (de-oracle).
# Layout: $DATA/ota/<slug>/{Yamabiko.ipa,manifest.plist,index.html,icon.png}
#         $DATA/ota/<slug>.prev/  (previous release, kept by `snapshot`)
# Usage:
#   ota-rollback.sh snapshot   # before deploying new OTA: copy current -> .prev
#   ota-rollback.sh rollback   # atomically swap current <-> .prev
#   ota-rollback.sh status     # show current/prev file sizes and mtimes
# Env: TSUBASA_PANEL_DATA (default /opt/stacks/tsubasa-panel/data)
set -euo pipefail
DATA="${TSUBASA_PANEL_DATA:-/opt/stacks/tsubasa-panel/data}"
CFG="$DATA/ota_config.json"
[[ -f "$CFG" ]] || { echo "no ota_config.json at $CFG" >&2; exit 1; }
SLUG="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("slug",""))' "$CFG")"
[[ -n "$SLUG" && "$SLUG" != */* ]] || { echo "invalid slug" >&2; exit 1; }
CUR="$DATA/ota/$SLUG"; PREV="$DATA/ota/$SLUG.prev"; FILES=(Yamabiko.ipa manifest.plist index.html icon.png)
case "${1:-status}" in
  snapshot)
    [[ -f "$CUR/Yamabiko.ipa" ]] || { echo "no current IPA to snapshot" >&2; exit 1; }
    rm -rf "$PREV.tmp"; mkdir -p "$PREV.tmp"
    for f in "${FILES[@]}"; do [[ -f "$CUR/$f" ]] && cp -a "$CUR/$f" "$PREV.tmp/$f"; done
    rm -rf "$PREV"; mv "$PREV.tmp" "$PREV"; echo "snapshot saved to $PREV" ;;
  rollback)
    [[ -f "$PREV/Yamabiko.ipa" && -f "$PREV/manifest.plist" ]] || { echo "no prev release to roll back to" >&2; exit 1; }
    TMP="$DATA/ota/$SLUG.swap.$$"; rm -rf "$TMP"; mkdir -p "$TMP"
    for f in "${FILES[@]}"; do [[ -f "$CUR/$f" ]] && cp -a "$CUR/$f" "$TMP/$f"; done
    for f in "${FILES[@]}"; do [[ -f "$PREV/$f" ]] && cp -a "$PREV/$f" "$CUR/$f.tmp" && mv "$CUR/$f.tmp" "$CUR/$f"; done
    rm -rf "$PREV"; mv "$TMP" "$PREV"; echo "rolled back; former current kept as .prev (rollback again to undo)" ;;
  status)
    for d in "$CUR" "$PREV"; do echo "== $d"; ls -la "$d" 2>/dev/null || echo "  (missing)"; done ;;
  *) echo "usage: $0 snapshot|rollback|status" >&2; exit 2 ;;
esac
