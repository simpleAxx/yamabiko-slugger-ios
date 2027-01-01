#!/usr/bin/env python3
"""Static regression tests for the Windows/manager/CI P1/P2 hardening
(2027-01-01 boundary audit part 4, items 10, 16-22 + suspected items).
Textual by design, like test_manager_p0.py; CI also runs a real
PowerShell AST parse. Run: python3 test_manager_p1p2.py
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
MGR = (ROOT / "ops/windows-client/manager.ps1").read_text(encoding="utf-8-sig")
MESH = (ROOT / "ops/windows-client/tsubasa-mesh/start-mesh.ps1").read_text(encoding="utf-8-sig")
BAT = (ROOT / "ops/windows-client/Switch-Exit.bat").read_text(encoding="utf-8")
BUILD = (ROOT / "windows/scripts/build-release.ps1").read_text()
ISS = (ROOT / "windows/installer/yamabiko.iss").read_text()
SVC = (ROOT / "windows/crates/yamabiko-daemon/src/service_win.rs").read_text()
PLAT = (ROOT / "windows/crates/yamabiko-app/src/win_platform.rs").read_text()
CI = (ROOT / ".github/workflows/ci.yml").read_text()
WIN = (ROOT / ".github/workflows/windows.yml").read_text()
IOS = (ROOT / ".github/workflows/build-ios.yml").read_text()
OTA = (ROOT / ".github/workflows/sign-and-deploy-ota.yml").read_text()
MAC = (ROOT / "ops/mac-build-ota.sh").read_text()
ROLL = (ROOT / "scripts/ota-rollback.sh").read_text()
DEPBOT = (ROOT / ".github/dependabot.yml").read_text()

FAILURES = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        FAILURES.append(name)


# 10: credential ACL + DPAPI + subscription URL not on command line
check("private-file ACL helper (icacls, SID grants)",
      "function Protect-PrivatePath" in MGR and "/inheritance:r" in MGR)
check("config/state written via private atomic writer",
      MGR.count("Write-PrivateTextFile -Path $ConfigPath") >= 2
      and "Protect-PrivatePath -Path $StateFile" in MGR)
check("cached node passwords DPAPI-encrypted at rest",
      "dpapi:v1:" in MGR and "ProtectedData]::Protect" in MGR
      and "Unprotect-DpapiText" in MGR)
check("curl URL/headers via stdin config, not argv",
      '"-K", "-"' in MGR and "StdinText" in MGR)
check("mesh-client copy strips subscription URL + ACLs identity files",
      "Strip the subscription URL" in MESH and 'Protect-PrivateFile (Join-Path $MeshDir "mesh.toml")' in MESH)
check("mesh invite fetched via curl stdin with size cap",
      "--max-filesize 65536" in MESH and "-K -" in MESH)

# 16: download caps per type + failover bound
check("per-type download caps", "MaxBytes 2097152" in MGR and "MaxBytes 4194304" in MGR)
check("failover bounded (20 nodes / 3 min)",
      "Select-Object -First 20" in MGR and "AddMinutes(3)" in MGR)
check("public-IP lookup https-only with cap",
      "http://ip.3322.net" not in MGR and "--max-filesize\", \"4096\"" in MGR)

# 17/嫌疑: junction/symlink, 8.3, PATH hijack
check("8.3 short names rejected", "'~\\d'" in MGR)
check("no bare powershell/curl/wscript PATH lookup",
      '"powershell.exe"' not in MGR and 'else { "curl.exe" }' not in MGR
      and "$script:WscriptExe" in MGR and "%WINDIR%\\System32" in BAT)
check("manifest duplicate paths rejected", "清单存在重复文件路径" in MGR)
check("two-phase manifest apply with rollback",
      ".sync-stage." in MGR and "manifest-apply-rolled-back" in MGR
      and "$stageFailed" in MGR)

# 18: cloud directives local confirmation, field allowlists, alignment
check("cloud autostart/mesh need local confirmation",
      "function Resolve-CloudBoolDirective" in MGR
      and "pendingCloudAutostart" in MGR and "Confirm-PendingCloudDirectives" in MGR)
check("check interval floor 5 minutes", "Max(5," in MGR)
check("node field allowlists",
      '@("auto", "udp", "tcp", "faketcp", "faketcp-auto")' in MGR
      and "function Test-TunAddr" in MGR and "function Test-HostName" in MGR)
check("paths/hello/pq/ports/hop parsed and written",
      all(k in MGR for k in ("Paths      = $paths", "Hello      = $hello",
                             "Pq         = $pq", "Ports      = $ports", "Hop        = $hop"))
      and '"hello = "' in MGR and '"ports = "' in MGR)
check("TOML control-char escaping", "'\\u{0:X4}'" in MGR and "function ConvertFrom-TomlString" in MGR)

# 19/20: switch rollback, bat quoting/encoding, mesh logic
check("switch/failover restore previous config on failure",
      MGR.count("prevConfigText") >= 2 and "prevCfgText" in MGR)
# 2.5 regression: echo "%pick%" prints the quotes, so ^[0-9] never matched
# and every number was rejected. Validate via $env:pick instead (also keeps
# user input off the command line); bat stays pure ASCII (codepoints).
check("bat numeric pick via env, pure ascii",
      "$env:pick -match" in BAT and 'echo "%pick%"' not in BAT
      and "echo %pick%" not in BAT and "findstr" not in BAT
      and all(ord(c) < 128 for c in BAT)
      and 'switch "%pick%"' in BAT)
check("mesh exe hash mismatch refuses elevation",
      "拒绝 Mesh 提权" in MGR)
check("exe signature/version-resource verified without executing",
      "Get-AuthenticodeSignature" in MGR and "FileVersionInfo" in MGR)

# 21: build/install/CI
check("SkipBuild provenance (version+commit+hash)",
      ".yamabiko-build.json" in BUILD and "refusing to package unverified" in BUILD)
check("dirty-tree release refusal", "AllowDirty" in BUILD)
check("dist recursive-delete guard", "expectedDist" in BUILD and "Assert-NoReparsePoint" in BUILD)
check("ISCC known-location only, no choco auto-install",
      "choco install" not in BUILD and "YAMABIKO_ISCC_SHA256" in BUILD)
check("optional code signing with require switch",
      "YAMABIKO_SIGN_CERT_THUMBPRINT" in BUILD and "YAMABIKO_REQUIRE_SIGNING" in BUILD)
check("installer downgrade guard + runasoriginaluser + narrow close filter",
      "Downgrading" in ISS and "runasoriginaluser" in ISS
      and "CloseApplicationsFilter=Yamabiko.exe,yamabiko-daemon.exe" in ISS)
check("uninstall service exit code checked + reparse-aware delete",
      "--uninstall-service" in ISS and "IsReparsePoint" in ISS)
check("all actions pinned to SHA",
      all(re.search(r"uses: [\w./-]+@[0-9a-f]{40}", line)
          for wf in (CI, WIN, IOS, OTA)
          for line in wf.splitlines() if "uses:" in line))
check("pip pinned via requirements file",
      "requirements-ci.txt" in CI
      and (ROOT / "requirements-ci.txt").read_text().strip().startswith("cryptography=="))
check("dependabot cargo+pip", "package-ecosystem: cargo" in DEPBOT
      and "package-ecosystem: pip" in DEPBOT)
check("XcodeGen/ldid/WWDR hash pinned",
      "85a9fc411a8d0c1679093b9cd56f6cc4d6b360758eb8a0819cc730e10730f63b" in IOS
      and "99b8c3052c188184e259b9c512f8ceb7c40ca89e44c99bb96b38c4bd635ff4df" in IOS
      and "dcf21878c77f4198e4b4614f03d696d89c66c66008d4244e1b99161aac91601f" in IOS
      and "85a9fc411a8d0c1679093b9cd56f6cc4d6b360758eb8a0819cc730e10730f63b" in MAC)
check("release job verifies SHA256SUMS + provenance",
      "SHA256 mismatch" in WIN and "BUILD-PROVENANCE.json" in WIN)
check("manager CI parses build-release + runs p1p2 tests",
      "build-release.ps1" in CI and "test_manager_p1p2.py" in CI)

# 22: OTA publish
check("OTA run provenance validated (workflow/branch/conclusion)",
      "run provenance OK" in OTA and "--branch main" in OTA)
check("OTA snapshot mandatory", "snapshot skipped" not in OTA)
check("OTA keychain cleanup always", "if: always()" in OTA)
check("OTA zip-slip check", "unsafe zip entries" in OTA and "unsafe zip entries" in IOS)
check("ota-rollback slug + whole-dir swap",
      '".."' in ROLL and 'mv "$CUR" "$TMP"' in ROLL and "prev release incomplete" in ROLL)

# 嫌疑: ProgramFiles env, daemon reparse, watchdog handover, log injection
check("service dir from Known Folder, env mismatch refused",
      "SHGetKnownFolderPath" in SVC and "FOLDERID_ProgramFiles" in SVC
      and "不一致，拒绝安装系统服务" in SVC)
check("daemon binary reparse rejected before spawn/elevate",
      "FILE_ATTRIBUTE_REPARSE_POINT" in PLAT)
check("watchdog AST version + same-version handover",
      "WatchdogSelfHash" in MGR and "Test-ScriptSelfTest -ScriptFile $ScriptPath" in MGR)
check("log/terminal injection sanitized",
      "function Sanitize-LogText" in MGR and MGR.count("Sanitize-LogText") >= 5)

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURES: {FAILURES}")
    sys.exit(1)
print("ALL PASS")
