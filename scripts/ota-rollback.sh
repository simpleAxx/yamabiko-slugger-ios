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
[[ "$SLUG" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$SLUG" != *".."* ]] || { echo "invalid slug" >&2; exit 1; }
CUR="$DATA/ota/$SLUG"; PREV="$DATA/ota/$SLUG.prev"; FILES=(Yamabiko.ipa manifest.plist index.html icon.png)
case "${1:-status}" in
  snapshot)
    [[ -f "$CUR/Yamabiko.ipa" && -f "$CUR/manifest.plist" && -f "$CUR/index.html" ]] || { echo "current OTA set incomplete, refusing snapshot" >&2; exit 1; }
    [[ ! -L "$CUR" ]] || { echo "refusing to snapshot symlinked OTA dir" >&2; exit 1; }
    rm -rf "$PREV.tmp"; mkdir -p "$PREV.tmp"
    for f in "${FILES[@]}"; do [[ -f "$CUR/$f" ]] && cp -a "$CUR/$f" "$PREV.tmp/$f"; done
    rm -rf "$PREV"; mv "$PREV.tmp" "$PREV"; echo "snapshot saved to $PREV" ;;
  rollback)
    [[ -f "$PREV/Yamabiko.ipa" && -f "$PREV/manifest.plist" ]] || { echo "no prev release to roll back to" >&2; exit 1; }
    # Whole-directory swap (rename is atomic on one filesystem):
    # per-file mv could leave a mixed old/new set, and a prev release
    # missing icon.png would keep the new icon. Require the core set
    # in prev, stage the former current, then swap directories.
    for f in Yamabiko.ipa manifest.plist index.html; do
      [[ -f "$PREV/$f" ]] || { echo "prev release incomplete: missing $f" >&2; exit 1; }
    done
    [[ ! -L "$CUR" && ! -L "$PREV" ]] || { echo "refusing to swap symlinked OTA dirs" >&2; exit 1; }
    TMP="$DATA/ota/$SLUG.swap.$$"; rm -rf "$TMP"
    mv "$CUR" "$TMP"
    if ! mv "$PREV" "$CUR"; then mv "$TMP" "$CUR"; echo "rollback swap failed, current restored" >&2; exit 1; fi
    mv "$TMP" "$PREV"; echo "rolled back; former current kept as .prev (rollback again to undo)" ;;
  status)
    for d in "$CUR" "$PREV"; do echo "== $d"; ls -la "$d" 2>/dev/null || echo "  (missing)"; done ;;
  *) echo "usage: $0 snapshot|rollback|status" >&2; exit 2 ;;
esac
