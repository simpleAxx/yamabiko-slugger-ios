#!/usr/bin/env python3
"""Static regression tests for the Windows/manager/CI P0 hardening.

These assert the security invariants from the 2027-01-01 boundary audit
(part 4, items 1-15) stay in place. They are intentionally textual:
manager.ps1 targets Windows PowerShell 5.1, and CI additionally runs a
real PowerShell AST parse. Run: python3 test_manager_p0.py
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
MGR = (ROOT / "ops/windows-client/manager.ps1").read_text(encoding="utf-8-sig")
MESH = (ROOT / "ops/windows-client/tsubasa-mesh/start-mesh.ps1").read_text(encoding="utf-8-sig")
WIN_YML = (ROOT / ".github/workflows/windows.yml").read_text()
CI_YML = (ROOT / ".github/workflows/ci.yml").read_text()
MAC = (ROOT / "ops/mac-build-ota.sh").read_text()
CONTROL = (ROOT / "windows/crates/yamabiko-daemon/src/control.rs").read_text()

FAILURES = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        FAILURES.append(name)


# 25: HTTPS everywhere, no redirect downgrade, no cross-host header leak
check("Assert-HttpsUrl exists and rejects non-https",
      "function Assert-HttpsUrl" in MGR and '$uri.Scheme -ne "https"' in MGR)
check("subscription fetch asserts https",
      'Assert-HttpsUrl -Url $Url -What "订阅地址"' in MGR)
check("curl does not follow redirects blindly (no -L)",
      '"-sS", "-L"' not in MGR and "--proto-redir" in MGR)
check("manual redirect re-asserts https and drops headers cross-host",
      MGR.count("重定向地址") >= 2 and MGR.count("$currentHeaders = @{}") >= 2)
check("dotnet redirect is manual",
      "AllowAutoRedirect = $false" in MGR)
check("download size cap", "67108864" in MGR)

# 26: hash mandatory, version monotonic, AST-only self-check
check("manifest file hash mandatory",
      "清单文件缺少合法 SHA256" in MGR)
check("self-update hash pin mandatory",
      "script sha256 pin required" in MGR)
check("mesh script hash mandatory",
      "Mesh 脚本缺少合法 SHA256" in MGR)
check("manager version monotonic (strictly newer)",
      "拒绝 manager 降级/同版替换" in MGR)
check("exe version monotonic + PE check",
      "拒绝降级 yamabiko.exe" in MGR and "0x4D" in MGR)
check("candidate script never executed for self-check",
      "manager-selftest.ps1" not in MGR.split("function Update-SelfScript")[1].split("function Invoke-UpdatedSelf")[0]
      and "Parser]::ParseFile" in MGR)
check("manager version bumped past 2.19",
      re.search(r'\$ManagerVersion = "2\.(2\d|[3-9]\d)"', MGR) is not None)

# 27: protected write/delete
check("write-side protected check",
      "受保护文件禁止清单覆盖" in MGR and "allowedExts" in MGR)
check("delete only previously managed files",
      "清单 delete 指向未托管文件" in MGR)
check("ADS/trailing-dot/reserved names rejected",
      'Contains(":")' in MGR and "TrimEnd('.', ' ')" in MGR)
check("reparse points rejected in safe path",
      "ReparsePoint" in MGR)

# 28: mesh elevation + daemon DACL
check("mesh name allowlisted before elevation",
      "^[A-Za-z0-9._-]{1,64}$" in MGR and "^[A-Za-z0-9._-]{1,64}$" in MESH)
check("mesh script hash pin checked before elevation",
      "meshScriptSha256" in MGR and "拒绝提权启动" in MGR)
check("elevated launch uses System32 powershell + quoted args",
      "Start-Process -FilePath $script:PowerShellExe -Verb RunAs" in MGR)
check("mesh invite must be https and derivable",
      'Scheme -ne "https"' in MESH and "nodes\\.txt" in MESH)
check("daemon token DACL has no Builtin Users read",
      ";;;BU" not in CONTROL and "Builtin Users" in CONTROL)
check("daemon token grants interactive user only",
      "WTSQueryUserToken" in CONTROL and "interactive_user_sid" in CONTROL)
check("daemon token ACL applied before writing token bytes",
      CONTROL.index("restrict_path_acl(&tmp_path") < CONTROL.index("f.write_all(token"))
check("daemon token ACL failure is fail-closed",
      "拒绝启动" in CONTROL)

# 29: CI token / release clobber / keychain password
build_job = WIN_YML.split("  release:")[0]
check("windows build job is read-only",
      "contents: write" not in build_job and "persist-credentials: false" in build_job)
check("release is create-only (no clobber)",
      "--clobber" not in WIN_YML and "refusing to clobber" in WIN_YML)
check("release job serialized + environment-gated",
      "group: windows-release" in WIN_YML and "environment: windows-release" in WIN_YML)
check("manager CI job exists",
      "windows-manager:" in CI_YML and "test_manager_p0.py" in CI_YML)
check("mac keychain password not hardcoded",
      re.search(r"unlock-keychain -p (?!\")\S+", MAC) is None
      and "YAMABIKO_KEYCHAIN_PASSWORD" in MAC)
check("mac BUILD_NUM/SLUG validated",
      "BUILD_NUM must be numeric" in MAC)

# 30: rollback / mutex / atomic state / pid identity / control owner
check("backup failure aborts overwrite",
      "备份失败，中止覆盖" in MGR and "return $false" in MGR)
check("bad exe hash blacklisted after rollback",
      "badExeSha256" in MGR and "熔断拒绝重复下发" in MGR)
check("denied checked before code sync",
      MGR.count("Denied accounts get no code updates") + MGR.count("A denied account must not receive code updates") == 2)
check("global manager mutex",
      "function Enter-ManagerMutex" in MGR and "Local\\YamabikoManager-" in MGR)
check("state write is atomic with .bak",
      "File]::Replace" in MGR and ".state.json.bak" in MGR or "$StateFile.bak" in MGR)
check("corrupt state quarantined, not silently reset",
      "corrupt-" in MGR)
check("pid files carry start time identity",
      "function Write-PidFile" in MGR and "Test-ProcessIdentity" in MGR)
check("core identity is exact path only",
      "command line merely containing" in MGR)
check("control plane listener owner verified",
      "function Test-ListenerOwner" in MGR and "9301 监听进程不是" in MGR)
check("user-stopped flag prevents resurrection",
      ".user-stopped" in MGR)

# Scheme A mesh layout + backups folder (2027-01-01, user confirmed)
check("mesh local layout preferred, sibling migration only",
      "function Sync-MeshIdentityToLocal" in MGR and "拒绝合并" in MGR
      and 'if (Test-Path $siblingScript' not in MGR)
check("mesh identity conflict refuses merge",
      "Mesh 身份冲突" in MGR)
check("duplicate mesh exe removed/parked",
      "function Remove-DuplicateMeshExe" in MGR)
check("manifest cannot plant duplicate mesh exe",
      "禁止清单下发重复副本" in MGR)
check("start-mesh uses shared parent exe only",
      'Join-Path $MeshDir "yamabiko.exe"' not in MESH
      and 'Join-Path $ParentDir "yamabiko.exe"' in MESH)
check("test-mesh-running shared exe only",
      "$meshExeCandidates" not in MGR)
check("exe update stops and restarts mesh",
      "$meshWasRunningApply" in MGR and MGR.count("$meshWasRunning =") >= 1 and "Get-Command Test-MeshRunning" in MGR
      and "Start-MeshCompanion" in MGR)
check("backups live in backups folder",
      "function Get-BackupPath" in MGR and "function Move-LegacyBackups" in MGR
      and '"backups"' in MGR)
check("manager version bumped to 2.28 (merged main P1/P2 + mesh-layout)",
      '$ManagerVersion = "2.28"' in MGR)
# Dual-port migration: ports= must survive parse -> cache -> toml as
# server-ports, grouped by profile, with drift forcing a rewrite.
check("ports parsed and validated",
      '$q.ContainsKey("ports")' in MGR and "$portNums -contains $pn" in MGR
      and '$transport -in @("tcp", "faketcp")' in MGR)
check("ports carried on node and in profile key",
      "Ports      = $ports" in MGR and "$ports`n$hop" in MGR)
check("toml writes server-ports array",
      '"server-ports = [$portList]"' in MGR)
check("ports never diffuse across exits group",
      "$nodePorts -eq $selectedPorts" in MGR
      and "diffuse 443 trial dials" in MGR)
check("server-ports drift forces rewrite",
      "function Test-ServerPortsDrift" in MGR
      and MGR.count("Test-ServerPortsDrift -Cfg $cfg") == 2
      and "$portsUnknown" in MGR)
check("empty sni rotates site pool, never refilled",
      "www.cloudflare.com" not in MGR
      and "if (-not [string]::IsNullOrWhiteSpace($SelectedNode.Sni))" in MGR)
# Mesh keep-alive: periodic rounds must relaunch a dead Mesh on their
# own (ASU 2027-01-01: config fixed by sync, Mesh stayed down because
# only the start flow ever invoked Start-MeshCompanion).
check("mesh keep-alive ensure exists with throttle",
      "function Ensure-MeshCompanionRunning" in MGR
      and "lastMeshStartAttempt" in MGR
      and "巡检发现 Mesh 未运行" in MGR)
check("allowMesh persisted for 304 rounds",
      "allowMesh            = $null" in MGR
      and "meshAllowUnknown" in MGR)
check("check-update ensures mesh in finally",
      MGR.count("Ensure-MeshCompanionRunning -Cloud $cloud") == 1)
check("watchdog ensures mesh periodically",
      "lastMeshEnsure" in MGR
      and MGR.count("Ensure-MeshCompanionRunning") >= 3)
# Stripped (allow_mesh=0) manager must not reference mesh functions:
# every Ensure call site sits inside MESH_COMPANION markers.
_stripped = re.sub(r"[ \t]*# <MESH_COMPANION_BEGIN>.*?# <MESH_COMPANION_END>[ \t]*\r?\n?",
                   "", MGR, flags=re.S)
# Pre-existing exe-update/rollback sites reference mesh helpers only
# behind Get-Command guards; the new keep-alive call sites must be
# fully inside markers so the stripped manager never calls them.
check("stripped manager has no mesh keep-alive references",
      "Ensure-MeshCompanionRunning" not in _stripped
      and "lastMeshEnsure" not in _stripped.split("lastMeshEnsure = [datetime]")[0].split("function Start-WatchLoop")[-1])

check("start-mesh builds config from mesh.toml, not main copy",
      "mesh-only config" in MESH and "ReadAllLines($meshToml" in MESH
      and "Where-Object { $_ -notmatch" not in MESH)
check("start-mesh redirects mesh logs",
      "RedirectStandardError" in MESH and "mesh.err.log" in MESH)
check("mesh script update clears keep-alive throttle",
      MGR.count('lastMeshStartAttempt = ""') >= 2)

check("only root wintun.dll may be planted by manifest",
      '仅允许根目录 wintun.dll' in MGR and '下载的 wintun.dll 不是 PE 文件' in MGR)

check("merged: cloud allow-mesh consent + persisted allowMesh",
      "Resolve-CloudBoolDirective" in MGR and "$stConsent.allowMesh = [bool]$applyMesh" in MGR
      and "cloudAllowMeshConsent -eq $false" in MGR)
check("merged: two-phase staged apply kept",
      "Apply phase (skipped entirely if any file failed staging)" in MGR
      and "$meshWasRunningApply" in MGR)
check("merged: start-mesh strips subscription, no [control] table",
      r"\[subscription\]" in MESH and '"[control]", "listen' not in MESH
      and "# start-mesh 1.5" in MESH)

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURES: {FAILURES}")
    sys.exit(1)
print("ALL PASS")
