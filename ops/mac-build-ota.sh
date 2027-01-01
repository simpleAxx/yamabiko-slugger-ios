#!/bin/zsh
set -euo pipefail
export https_proxy=http://10.0.2.2:20808 http_proxy=http://10.0.2.2:20808
export DEVELOPER_DIR=/Applications/Xcode-26.6.0.app/Contents/Developer
BUILD_NUM="${1:-79}"
SLUG="${2:?slug required}"
case "$BUILD_NUM" in
  *[!0-9]*|"") echo "error: BUILD_NUM must be numeric" >&2; exit 1 ;;
esac
case "$SLUG" in
  *[!A-Za-z0-9._-]*|"."|".."|"") echo "error: SLUG contains illegal characters" >&2; exit 1 ;;
esac
cd ~/yamabiko-push
if [ -n "$(git status --porcelain)" ]; then
  echo "error: ~/yamabiko-push has uncommitted changes; refusing to build OTA from a dirty tree" >&2
  exit 1
fi
git checkout main -q
git pull -q
echo "HEAD $(git rev-parse --short HEAD)"
# tests
(cd packages/TsubasaCore && swift test 2>&1 | tail -5)
# xcodegen
if ! command -v xcodegen >/dev/null; then
  if [ -x ~/bin/xcodegen ]; then export PATH="$HOME/bin:$PATH";
  else
    mkdir -p ~/bin
    curl -fsSL --max-filesize 67108864 https://github.com/yonaskolb/XcodeGen/releases/download/2.49.1/xcodegen.zip -o /tmp/xg.zip
    echo "85a9fc411a8d0c1679093b9cd56f6cc4d6b360758eb8a0819cc730e10730f63b  /tmp/xg.zip" | shasum -a 256 -c -
    python3 -c 'import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); bad=[n for n in z.namelist() if n.startswith("/") or ".." in n.split("/")]; sys.exit("unsafe zip entries") if bad else None' /tmp/xg.zip
    unzip -qo /tmp/xg.zip -d /tmp/xg
    cp /tmp/xg/xcodegen/bin/xcodegen ~/bin/; mkdir -p ~/bin/share; cp -R /tmp/xg/xcodegen/share/xcodegen ~/bin/share/ 2>/dev/null || true
    export PATH="$HOME/bin:$PATH"
  fi
fi
(cd ios && xcodegen generate)
APP_VERSION=$(grep -m1 'MARKETING_VERSION' ios/project.yml | sed -E 's/.*"([0-9.]+)".*/\1/')
echo "version $APP_VERSION build $BUILD_NUM"
WORK=/tmp/yb-build79; rm -rf "$WORK"; mkdir -p "$WORK"
xcodebuild archive -project ios/Yamabiko.xcodeproj -scheme Yamabiko -configuration Release \
  -destination "generic/platform=iOS" -archivePath "$WORK/Yamabiko.xcarchive" \
  MARKETING_VERSION="$APP_VERSION" APP_BUNDLE_ID=com.theslugger.yamabiko \
  EXT_BUNDLE_ID=com.theslugger.yamabiko.tunnel CURRENT_PROJECT_VERSION="$BUILD_NUM" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  > "$WORK/archive.log" 2>&1 || { tail -50 "$WORK/archive.log"; exit 1; }
echo "archive ok"
mkdir -p "$WORK/Payload"
cp -R "$WORK/Yamabiko.xcarchive/Products/Applications/Yamabiko.app" "$WORK/Payload/"
for doc in LICENSE NOTICE THIRD_PARTY_NOTICES.md; do cp "$doc" "$WORK/Payload/Yamabiko.app/$doc"; done
APP="$WORK/Payload/Yamabiko.app"; EXT="$APP/PlugIns/PacketTunnel.appex"
# entitlements from profile
python3 - ~/certs/profile.mobileprovision "$WORK/entitlements.plist" <<'PY'
import plistlib, sys
raw=open(sys.argv[1],"rb").read(); s=raw.find(b"<plist"); e=raw.find(b"</plist>")+8
pe=plistlib.loads(raw[s:e])["Entitlements"]
ent={"application-identifier":pe["application-identifier"],
 "com.apple.developer.team-identifier":pe["com.apple.developer.team-identifier"],
 "com.apple.developer.networking.networkextension":["packet-tunnel-provider"],
 "get-task-allow":bool(pe.get("get-task-allow",False))}
# preserve keychain groups if present
if "keychain-access-groups" in pe: ent["keychain-access-groups"]=pe["keychain-access-groups"]
plistlib.dump(ent, open(sys.argv[2],"wb"))
PY
KC="$HOME/Library/Keychains/yamabiko-signing.keychain-db"
# Keychain password must NOT live in the repo. Provide it via
# YAMABIKO_KEYCHAIN_PASSWORD or a 0600 file ~/.yamabiko-keychain-pass.
# (The previously committed password must be rotated: it remains in
# git history even after this change.)
KC_PASS="${YAMABIKO_KEYCHAIN_PASSWORD:-}"
if [ -z "$KC_PASS" ] && [ -f "$HOME/.yamabiko-keychain-pass" ]; then
  KC_PASS="$(cat "$HOME/.yamabiko-keychain-pass")"
fi
if [ -z "$KC_PASS" ]; then
  echo "error: set YAMABIKO_KEYCHAIN_PASSWORD or create ~/.yamabiko-keychain-pass (chmod 600)" >&2
  exit 1
fi
security unlock-keychain -p "$KC_PASS" "$KC"
unset KC_PASS
SIGN_ID=$(security find-identity -v -p codesigning "$KC" | awk -F'"' '/Distribution/{print $2; exit}')
test -n "$SIGN_ID"
cp ~/certs/profile.mobileprovision "$EXT/embedded.mobileprovision"
cp ~/certs/profile.mobileprovision "$APP/embedded.mobileprovision"
rm -rf "$EXT/_CodeSignature" "$APP/_CodeSignature"
codesign --force --sign "$SIGN_ID" --keychain "$KC" --entitlements "$WORK/entitlements.plist" --generate-entitlement-der "$EXT"
codesign --force --sign "$SIGN_ID" --keychain "$KC" --entitlements "$WORK/entitlements.plist" --generate-entitlement-der "$APP"
codesign --verify --deep --strict "$APP"
echo "codesign ok"
OUT=~/ota-out-$BUILD_NUM; rm -rf "$OUT"; mkdir -p "$OUT"
(cd "$WORK" && ditto -c -k --sequesterRsrc --keepParent Payload "$OUT/Yamabiko.ipa")
BID=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Info.plist")
IPA_URL="https://serve-sub.999330.xyz/ota/${SLUG}/Yamabiko.ipa"
MANIFEST_URL="https://serve-sub.999330.xyz/ota/${SLUG}/manifest.plist"
cat > "$OUT/manifest.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>items</key><array><dict>
<key>assets</key><array><dict><key>kind</key><string>software-package</string><key>url</key><string>${IPA_URL}</string></dict></array>
<key>metadata</key><dict><key>bundle-identifier</key><string>${BID}</string><key>bundle-version</key><string>${APP_VERSION}</string><key>kind</key><string>software</string><key>title</key><string>Yamabiko</string></dict>
</dict></array></dict></plist>
EOF
BUILD_TIME=$(TZ=Asia/Shanghai date '+%Y-%m-%d %H:%M:%S')
cat > "$OUT/index.html" <<EOF
<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/><title>安装 Yamabiko iOS</title>
<style>body{font-family:-apple-system,sans-serif;background:#0f172a;color:#f8fafc;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}.card{background:#1e293b;border-radius:20px;padding:32px 24px;max-width:360px;width:100%;text-align:center}h1{margin:0 0 8px}.meta{color:#94a3b8;font-size:14px;margin-bottom:24px;line-height:1.6}.btn{display:block;background:#2563eb;color:#fff;text-decoration:none;font-weight:600;font-size:17px;padding:14px;border-radius:14px;margin-bottom:12px}.btn-sec{display:block;background:#334155;color:#e2e8f0;text-decoration:none;font-size:14px;padding:10px;border-radius:12px}.tip{color:#64748b;font-size:12px;margin-top:18px;line-height:1.5}</style></head>
<body><div class="card"><h1>Yamabiko</h1><div class="meta">版本 ${APP_VERSION} (Build ${BUILD_NUM})<br/>构建时间：${BUILD_TIME}</div>
<a class="btn" href="itms-services://?action=download-manifest&amp;url=${MANIFEST_URL}">一键安装到 iPhone</a>
<a class="btn-sec" href="${IPA_URL}">下载已签名 IPA</a>
<div class="tip">请使用 iPhone Safari 打开本页面并点击「一键安装」<br/>安装完成后将自动覆盖更新并保留现有配置</div></div></body></html>
EOF
ls -la "$OUT"; shasum -a 256 "$OUT/Yamabiko.ipa"
echo "OTA_OUT_READY $OUT build $BUILD_NUM"
