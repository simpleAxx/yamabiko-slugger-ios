<#
.SYNOPSIS
  Build the Yamabiko Windows release artifacts: Inno Setup installer,
  portable zip and SHA256SUMS.txt, into windows/dist/.

.DESCRIPTION
  Stages windows/dist/portable/ with Yamabiko.exe, yamabiko-daemon.exe, the
  pinned official Wintun 0.14.1 amd64 wintun.dll (archive and DLL SHA-256
  verified against the digests pinned in
  crates/yamabiko-daemon/src/tun_win.rs) and the license/notice files the
  installer script expects, then compiles installer/yamabiko.iss with
  Inno Setup (ISCC). Inno Setup is used from PATH / the default install
  location, or installed via Chocolatey when available (CI runners).

.PARAMETER Version
  Release version, e.g. 3.8.9. Defaults to [workspace.package] version in
  windows/Cargo.toml and must match it when given, so artifacts can never
  be mislabelled relative to the binaries inside.

.PARAMETER SkipBuild
  Skip `cargo build --workspace --release` and reuse existing
  windows/target/release binaries.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [switch]$SkipBuild,
    [switch]$AllowDirty
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$WindowsDir = Split-Path -Parent $PSScriptRoot
$RepoDir = Split-Path -Parent $WindowsDir
$DistDir = Join-Path $WindowsDir "dist"
$PortableDir = Join-Path $DistDir "portable"

# Pinned official Wintun 0.14.1 digests; keep in sync with
# EXPECTED_WINTUN_AMD64_SHA256 in crates/yamabiko-daemon/src/tun_win.rs.
$WintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
$WintunZipSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
$WintunDllSha256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

function Assert-Sha256([string]$Path, [string]$Expected, [string]$What) {
    $actual = Get-Sha256 $Path
    if ($actual -ne $Expected) {
        throw "$What SHA-256 mismatch: expected $Expected, got $actual ($Path)"
    }
    Write-Host "$What SHA-256 OK: $actual"
}

function Get-GitState {
    $git = Get-Command git -ErrorAction SilentlyContinue
    if (-not $git) { return [PSCustomObject]@{ Commit = ""; Dirty = $false; Available = $false } }
    Push-Location $RepoDir
    try {
        $commit = (& git rev-parse HEAD 2>$null | Select-Object -First 1)
        $dirtyLines = @(& git status --porcelain -- windows ops/windows-client 2>$null)
        return [PSCustomObject]@{
            Commit    = if ($commit) { ([string]$commit).Trim() } else { "" }
            Dirty     = ($dirtyLines.Count -gt 0)
            Available = $true
        }
    } finally { Pop-Location }
}

function Assert-NoReparsePoint([string]$Path) {
    if (Test-Path $Path) {
        $item = Get-Item -Path $Path -Force
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to operate on reparse point (junction/symlink): $Path"
        }
    }
}

function Invoke-CodeSign([string]$Path) {
    # Optional Authenticode signing: set YAMABIKO_SIGN_CERT_THUMBPRINT
    # (certificate in CurrentUser/LocalMachine My store) to sign;
    # YAMABIKO_REQUIRE_SIGNING=1 makes a missing/invalid signature a
    # hard failure for release builds once a certificate exists.
    $thumb = $env:YAMABIKO_SIGN_CERT_THUMBPRINT
    if (-not $thumb) {
        if ($env:YAMABIKO_REQUIRE_SIGNING -eq "1") {
            throw "YAMABIKO_REQUIRE_SIGNING=1 but YAMABIKO_SIGN_CERT_THUMBPRINT is not set"
        }
        Write-Host "Code signing skipped (no YAMABIKO_SIGN_CERT_THUMBPRINT): $Path"
        return
    }
    $signtool = $null
    foreach ($cand in @(
        "${env:ProgramFiles(x86)}\Windows Kits\10\bin\x64\signtool.exe",
        "$env:ProgramFiles\Windows Kits\10\bin\x64\signtool.exe"
    )) {
        if ($cand -and (Test-Path $cand)) { $signtool = $cand; break }
    }
    if (-not $signtool) {
        $kits = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending | Select-Object -First 1
        if ($kits) {
            $cand = Join-Path $kits.FullName "x64\signtool.exe"
            if (Test-Path $cand) { $signtool = $cand }
        }
    }
    if (-not $signtool) { throw "signtool.exe not found under Windows Kits; cannot code-sign $Path" }
    & $signtool sign /sha1 $thumb /fd SHA256 /tr "https://timestamp.digicert.com" /td SHA256 $Path
    if ($LASTEXITCODE -ne 0) { throw "signtool failed for $Path (exit $LASTEXITCODE)" }
    $sig = Get-AuthenticodeSignature -FilePath $Path
    if ($sig.Status -ne "Valid") { throw "Authenticode verification failed for $Path : $($sig.Status)" }
    Write-Host "Code-signed and verified: $Path"
}

# --- Resolve and validate version -------------------------------------------
$cargoToml = Get-Content -Raw (Join-Path $WindowsDir "Cargo.toml")
if ($cargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
    throw "Could not parse workspace version from windows/Cargo.toml"
}
$CargoVersion = $Matches[1]
if (-not $Version) { $Version = $CargoVersion }
if ($Version -ne $CargoVersion) {
    throw "Version '$Version' does not match windows/Cargo.toml version '$CargoVersion'; bump Cargo.toml first."
}
Write-Host "Building Yamabiko Windows v$Version"

# --- Build -------------------------------------------------------------------
$ReleaseDir = Join-Path $WindowsDir "target\release"
$ProvenancePath = Join-Path $ReleaseDir ".yamabiko-build.json"
$gitState = Get-GitState
if ($gitState.Available -and $gitState.Dirty -and -not $AllowDirty) {
    throw "Working tree has uncommitted changes under windows/ or ops/windows-client; refusing to build a release from a dirty tree (use -AllowDirty for local test builds)."
}
if (-not $SkipBuild) {
    Push-Location $WindowsDir
    try {
        cargo build --workspace --release --locked
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    } finally { Pop-Location }
    foreach ($exe in @("Yamabiko.exe", "yamabiko-daemon.exe")) {
        Invoke-CodeSign (Join-Path $ReleaseDir $exe)
    }
    $prov = [ordered]@{
        version   = $Version
        commit    = $gitState.Commit
        dirty     = [bool]$gitState.Dirty
        builtAt   = (Get-Date).ToUniversalTime().ToString("o")
        artifacts = [ordered]@{
            "Yamabiko.exe"        = Get-Sha256 (Join-Path $ReleaseDir "Yamabiko.exe")
            "yamabiko-daemon.exe" = Get-Sha256 (Join-Path $ReleaseDir "yamabiko-daemon.exe")
        }
    }
    New-Item -ItemType Directory -Force -Path $ReleaseDir | Out-Null
    Set-Content -Path $ProvenancePath -Value ($prov | ConvertTo-Json -Depth 4) -Encoding utf8
} else {
    # -SkipBuild must never relabel stale binaries with a new version:
    # require the provenance record written by the real build and
    # verify version, commit and binary hashes against it.
    if (-not (Test-Path $ProvenancePath)) {
        throw "-SkipBuild requires $ProvenancePath from a previous full build; refusing to package unverified binaries."
    }
    $prov = Get-Content -Raw $ProvenancePath | ConvertFrom-Json
    if ($prov.version -ne $Version) {
        throw "-SkipBuild binaries were built as v$($prov.version), not v$Version; rebuild instead of relabelling."
    }
    if ($gitState.Available -and $gitState.Commit -and $prov.commit -and $prov.commit -ne $gitState.Commit) {
        throw "-SkipBuild binaries were built from commit $($prov.commit), HEAD is $($gitState.Commit); rebuild."
    }
    foreach ($exe in @("Yamabiko.exe", "yamabiko-daemon.exe")) {
        $expected = $prov.artifacts.$exe
        if (-not $expected -or (Get-Sha256 (Join-Path $ReleaseDir $exe)) -ne $expected) {
            throw "-SkipBuild binary $exe does not match its build provenance hash; rebuild."
        }
    }
    Write-Host "-SkipBuild provenance verified (v$Version, commit $($prov.commit))"
}

foreach ($exe in @("Yamabiko.exe", "yamabiko-daemon.exe")) {
    if (-not (Test-Path (Join-Path $ReleaseDir $exe))) {
        throw "Missing $exe in $ReleaseDir; build first (or drop -SkipBuild)."
    }
    Assert-NoReparsePoint (Join-Path $ReleaseDir $exe)
}

# --- Stage portable directory -------------------------------------------------
# Recursive delete guard: dist must be exactly <windows>/dist, a real
# directory (not a junction), before anything is removed.
$expectedDist = [System.IO.Path]::GetFullPath((Join-Path $WindowsDir "dist"))
if ([System.IO.Path]::GetFullPath($DistDir) -ine $expectedDist) {
    throw "DistDir resolved outside the expected location: $DistDir"
}
Assert-NoReparsePoint $DistDir
if (Test-Path $DistDir) {
    foreach ($child in Get-ChildItem -Path $DistDir -Force) {
        Assert-NoReparsePoint $child.FullName
    }
    Remove-Item -Recurse -Force $DistDir
}
New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null

Copy-Item (Join-Path $ReleaseDir "Yamabiko.exe") $PortableDir
Copy-Item (Join-Path $ReleaseDir "yamabiko-daemon.exe") $PortableDir
foreach ($doc in @("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md")) {
    Copy-Item (Join-Path $RepoDir $doc) $PortableDir
}

# Official Wintun 0.14.1 amd64 DLL, digest-verified before staging.
$WintunZip = Join-Path $DistDir "wintun-0.14.1.zip"
$WintunExtract = Join-Path $DistDir "wintun-extract"
Write-Host "Downloading $WintunUrl"
Invoke-WebRequest -UseBasicParsing -Uri $WintunUrl -OutFile $WintunZip -MaximumRedirection 3
if ((Get-Item $WintunZip).Length -gt 16777216) { throw "wintun zip exceeds 16MB cap" }
Assert-Sha256 $WintunZip $WintunZipSha256 "wintun-0.14.1.zip"
Expand-Archive -Path $WintunZip -DestinationPath $WintunExtract -Force

$WintunDll = Get-ChildItem -Recurse -Path $WintunExtract -Filter "wintun.dll" |
    Where-Object { $_.FullName -match 'bin[\\/]amd64[\\/]wintun\.dll$' } |
    Select-Object -First 1
if (-not $WintunDll) { throw "amd64 wintun.dll not found in $WintunUrl archive" }
Assert-Sha256 $WintunDll.FullName $WintunDllSha256 "wintun.dll (amd64)"
Copy-Item $WintunDll.FullName (Join-Path $PortableDir "wintun.dll")

$WintunLicense = Get-ChildItem -Recurse -Path $WintunExtract -Filter "LICENSE.txt" |
    Select-Object -First 1
if (-not $WintunLicense) { throw "LICENSE.txt not found in $WintunUrl archive" }
Copy-Item $WintunLicense.FullName (Join-Path $PortableDir "WINTUN-LICENSE.txt")

Remove-Item -Force $WintunZip
Remove-Item -Recurse -Force $WintunExtract

# --- Portable zip --------------------------------------------------------------
$PortableZipName = "Yamabiko-Windows-v$Version-x64-Portable.zip"
$PortableZip = Join-Path $DistDir $PortableZipName
Get-ChildItem -Path $PortableDir | Compress-Archive -DestinationPath $PortableZip -Force
Write-Host "Portable zip: $PortableZip"

# --- Inno Setup installer --------------------------------------------------------
function Find-Iscc {
    # Known install locations only: a PATH lookup could pick up a
    # planted ISCC.exe from a user-writable directory. No auto-install
    # (unpinned Chocolatey package) either -- Inno Setup is a build
    # prerequisite, present on GitHub windows runners.
    foreach ($candidate in @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 7\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 7\ISCC.exe"
    )) {
        if ($candidate -and (Test-Path $candidate)) { return $candidate }
    }
    return $null
}

$Iscc = Find-Iscc
if (-not $Iscc) {
    throw "Inno Setup (ISCC.exe) not found in Program Files. Install Inno Setup 6 from https://jrsoftware.org/isinfo.php and re-run."
}
Assert-NoReparsePoint $Iscc
if ($env:YAMABIKO_ISCC_SHA256) {
    Assert-Sha256 $Iscc $env:YAMABIKO_ISCC_SHA256.ToLowerInvariant() "ISCC.exe"
}
$isccVersion = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Iscc).FileVersion
Write-Host "Using Inno Setup: $Iscc (version $isccVersion)"

$IssPath = Join-Path $WindowsDir "installer\yamabiko.iss"
& $Iscc "/DMyAppVersion=$Version" "/DDistDir=$PortableDir" "/DOutputDirPath=$DistDir" $IssPath
if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }

$SetupName = "Yamabiko-Windows-v$Version-x64-Setup.exe"
$SetupExe = Join-Path $DistDir $SetupName
if (-not (Test-Path $SetupExe)) { throw "Installer not produced: $SetupExe" }
Invoke-CodeSign $SetupExe
Write-Host "Installer: $SetupExe"
Copy-Item $ProvenancePath (Join-Path $DistDir "BUILD-PROVENANCE.json")

# --- SHA256SUMS ------------------------------------------------------------------
$SumsPath = Join-Path $DistDir "SHA256SUMS.txt"
$lines = foreach ($name in @($SetupName, $PortableZipName, "BUILD-PROVENANCE.json")) {
    "$(Get-Sha256 (Join-Path $DistDir $name))  $name"
}
Set-Content -Path $SumsPath -Value $lines -Encoding ascii
Write-Host "SHA256SUMS:"
$lines | ForEach-Object { Write-Host "  $_" }
