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
    [switch]$SkipBuild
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
if (-not $SkipBuild) {
    Push-Location $WindowsDir
    try {
        cargo build --workspace --release --locked
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    } finally { Pop-Location }
}

$ReleaseDir = Join-Path $WindowsDir "target\release"
foreach ($exe in @("Yamabiko.exe", "yamabiko-daemon.exe")) {
    if (-not (Test-Path (Join-Path $ReleaseDir $exe))) {
        throw "Missing $exe in $ReleaseDir; build first (or drop -SkipBuild)."
    }
}

# --- Stage portable directory -------------------------------------------------
if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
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
Invoke-WebRequest -UseBasicParsing -Uri $WintunUrl -OutFile $WintunZip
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
    $cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($candidate in @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    )) {
        if ($candidate -and (Test-Path $candidate)) { return $candidate }
    }
    return $null
}

$Iscc = Find-Iscc
if (-not $Iscc) {
    if (Get-Command choco -ErrorAction SilentlyContinue) {
        Write-Host "Inno Setup not found; installing via Chocolatey..."
        choco install innosetup -y --no-progress
        if ($LASTEXITCODE -ne 0) { throw "choco install innosetup failed with exit code $LASTEXITCODE" }
        $Iscc = Find-Iscc
    }
}
if (-not $Iscc) {
    throw "Inno Setup (ISCC.exe) not found. Install Inno Setup 6 from https://jrsoftware.org/isinfo.php and re-run."
}
Write-Host "Using Inno Setup: $Iscc"

$IssPath = Join-Path $WindowsDir "installer\yamabiko.iss"
& $Iscc "/DMyAppVersion=$Version" "/DDistDir=$PortableDir" "/DOutputDirPath=$DistDir" $IssPath
if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }

$SetupName = "Yamabiko-Windows-v$Version-x64-Setup.exe"
$SetupExe = Join-Path $DistDir $SetupName
if (-not (Test-Path $SetupExe)) { throw "Installer not produced: $SetupExe" }
Write-Host "Installer: $SetupExe"

# --- SHA256SUMS ------------------------------------------------------------------
$SumsPath = Join-Path $DistDir "SHA256SUMS.txt"
$lines = foreach ($name in @($SetupName, $PortableZipName)) {
    "$(Get-Sha256 (Join-Path $DistDir $name))  $name"
}
Set-Content -Path $SumsPath -Value $lines -Encoding ascii
Write-Host "SHA256SUMS:"
$lines | ForEach-Object { Write-Host "  $_" }
