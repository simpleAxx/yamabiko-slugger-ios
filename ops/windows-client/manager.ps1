param(
    [Parameter(Position = 0)]
    [ValidateSet("start", "stop", "cleanup", "restart", "status", "switch", "check-update", "watch", "selftest")]
    [string]$Action = "start",

    [Parameter(Position = 1)]
    [string]$Target = "",

    [switch]$Silent,
    [switch]$SkipSelfUpdate,
    [switch]$NotifyResult
)

$ErrorActionPreference = "Stop"
$BaseDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ScriptPath = $MyInvocation.MyCommand.Path
$ExePath = Join-Path $BaseDir "yamabiko.exe"
$ConfigPath = Join-Path $BaseDir "yamabiko-v2rayn.toml"
$LogPath = Join-Path $BaseDir "yamabiko.log"
$ErrLogPath = Join-Path $BaseDir "yamabiko.log.err"
$PidFile = Join-Path $BaseDir "yamabiko.pid"
$WatchPidFile = Join-Path $BaseDir "yamabiko-watch.pid"
$StateFile = Join-Path $BaseDir ".state.json"
$UpdateLogPath = Join-Path $BaseDir "update.log"
$BackupDir = Join-Path $BaseDir "backups"

$SocksHost = "127.0.0.1"
$SocksPort = 1081
$ControlBase = "http://127.0.0.1:9301"
$ControlSock = Join-Path $BaseDir "yamabiko-v2rayn.sock"
$PerNodeTimeoutSeconds = 12
$ManagerVersion = "2.28"
$script:CachedRealIpv4 = ""
# Prefer the System32 curl.exe over PATH lookup (PATH may contain
# user-writable directories ahead of System32).
# System32 absolute paths ONLY: a PATH lookup could be hijacked by a
# user-writable directory placed ahead of System32 (worst case in the
# elevated Mesh launch). Missing System32 curl just disables the curl
# tier; the .NET tier remains.
$script:CurlPath = Join-Path $env:WINDIR "System32\curl.exe"
if (-not (Test-Path $script:CurlPath -PathType Leaf)) { $script:CurlPath = "" }
$script:PowerShellExe = Join-Path $env:WINDIR "System32\WindowsPowerShell\v1.0\powershell.exe"
$script:IcaclsExe = Join-Path $env:WINDIR "System32\icacls.exe"
$script:WscriptExe = Join-Path $env:WINDIR "System32\wscript.exe"
$StoppedFlagFile = Join-Path $BaseDir ".user-stopped"
$script:ManagerMutex = $null
$script:OwnerCache = @{}

function Assert-HttpsUrl {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Url, [string]$What = "URL")
    $uri = $null
    if (-not [uri]::TryCreate($Url.Trim(), [System.UriKind]::Absolute, [ref]$uri)) {
        throw "$What 不是合法的绝对 URL，已拒绝"
    }
    if ($uri.Scheme -ne "https" -or [string]::IsNullOrWhiteSpace($uri.Host)) {
        throw "$What 必须使用 https，已拒绝：$($uri.Scheme)://$($uri.Host)"
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        throw "$What 不得包含 userinfo，已拒绝"
    }
    return $uri
}


function Sanitize-LogText {
    # Node names / cloud messages / exception text are attacker- or
    # server-influenced: strip ANSI escapes and control characters so
    # they cannot forge log lines or terminal output, and cap length.
    param([AllowEmptyString()][string]$Text, [int]$MaxLen = 500)
    if ($null -eq $Text) { return "" }
    $clean = $Text -replace "`e\[[0-9;]*[A-Za-z]", ""
    $clean = $clean -replace "[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "?"
    $clean = $clean.Replace("`r", " ").Replace("`n", " ")
    if ($clean.Length -gt $MaxLen) { $clean = $clean.Substring(0, $MaxLen) + "..." }
    return $clean
}

function Protect-PrivatePath {
    # Credential-bearing files (config with node password + subscription
    # token, state with cached nodes, mesh-client.toml) must not inherit
    # a loose directory ACL: restrict to current user + SYSTEM +
    # Administrators. Best-effort but logged; never throws.
    param([Parameter(Mandatory)][string]$Path, [switch]$Directory)
    try {
        if (-not (Test-Path $Path)) { return }
        if (-not (Test-Path $script:IcaclsExe -PathType Leaf)) { return }
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $grant = if ($Directory) { "(OI)(CI)F" } else { "F" }
        $argsList = @($Path, "/inheritance:r",
            "/grant:r", "*${sid}:$grant",
            "/grant:r", "*S-1-5-18:$grant",
            "/grant:r", "*S-1-5-32-544:$grant")
        & $script:IcaclsExe @argsList | Out-Null
    } catch { }
}

function Write-PrivateTextFile {
    # Atomic (unique tmp + replace) and ACL-restricted before the
    # content lands at the destination name.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Text,
          [System.Text.Encoding]$Encoding = $Utf8NoBom)
    $tmp = "$Path.tmp.$PID." + [guid]::NewGuid().ToString("N")
    [System.IO.File]::WriteAllText($tmp, $Text, $Encoding)
    Protect-PrivatePath -Path $tmp
    try {
        if (Test-Path $Path -PathType Leaf) {
            [System.IO.File]::Replace($tmp, $Path, $null)
        } else {
            [System.IO.File]::Move($tmp, $Path)
        }
    } finally {
        if (Test-Path $tmp -PathType Leaf) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
    }
    Protect-PrivatePath -Path $Path
}

function Protect-DpapiText {
    param([AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    if ($Text.StartsWith("dpapi:v1:")) { return $Text }
    try {
        Add-Type -AssemblyName System.Security -ErrorAction Stop
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        $enc = [System.Security.Cryptography.ProtectedData]::Protect(
            $bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return "dpapi:v1:" + [Convert]::ToBase64String($enc)
    } catch { return $Text }
}

function Unprotect-DpapiText {
    param([AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text) -or -not $Text.StartsWith("dpapi:v1:")) { return $Text }
    try {
        Add-Type -AssemblyName System.Security -ErrorAction Stop
        $enc = [Convert]::FromBase64String($Text.Substring(9))
        $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $enc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return [System.Text.Encoding]::UTF8.GetString($bytes)
    } catch { return "" }
}

function Test-TunAddr {
    param([AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $v = $Value.Trim()
    if ($v.ToLowerInvariant() -eq "none") { return $true }
    $addrPart = $v
    if ($v.Contains("/")) {
        $bits = $v.Split("/")
        if ($bits.Count -ne 2) { return $false }
        $addrPart = $bits[0]
        $prefix = 0
        if (-not [int]::TryParse($bits[1], [ref]$prefix)) { return $false }
        $maxPrefix = if ($addrPart.Contains(":")) { 128 } else { 32 }
        if ($prefix -lt 0 -or $prefix -gt $maxPrefix) { return $false }
    }
    $addr = $null
    return [System.Net.IPAddress]::TryParse($addrPart, [ref]$addr)
}

function Test-HostName {
    param([AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value.Length -gt 253) { return $false }
    $addr = $null
    if ([System.Net.IPAddress]::TryParse($Value.Trim().Trim("[]"), [ref]$addr)) { return $true }
    return ($Value -match '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
}

function Test-ListenerOwner {
    # The local control plane (9301/9302) and SOCKS (1081) have no auth
    # token in the core binary, so never trust a response merely because
    # something listens on the port: the listening process must be the
    # expected yamabiko.exe (by pid and/or full path). This blocks a
    # local process from squatting the port and faking secured=true,
    # and stops /quit or /switch being sent to a foreign process.
    param([Parameter(Mandatory)][int]$Port, [int]$ExpectedPid = 0, [string]$ExpectedPath = "")
    $cacheKey = "$Port|$ExpectedPid|$ExpectedPath"
    $now = Get-Date
    if ($script:OwnerCache.ContainsKey($cacheKey)) {
        $hit = $script:OwnerCache[$cacheKey]
        if (($now - $hit.At).TotalSeconds -lt 5) { return $hit.Ok }
    }
    $ok = $false
    try {
        $conns = @(Get-NetTCPConnection -LocalAddress "127.0.0.1" -LocalPort $Port -State Listen -ErrorAction Stop)
        foreach ($c in $conns) {
            $ownerPid = [int]$c.OwningProcess
            if ($ExpectedPid -gt 0 -and $ownerPid -ne $ExpectedPid) { continue }
            if ($ExpectedPath) {
                $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$ownerPid" -ErrorAction SilentlyContinue
                $pPath = if ($cim) { [string]$cim.ExecutablePath } else { "" }
                if (-not $pPath) { continue }
                if ([System.IO.Path]::GetFullPath($pPath) -ine [System.IO.Path]::GetFullPath($ExpectedPath)) { continue }
            }
            $ok = $true
            break
        }
    } catch {
        # Get-NetTCPConnection unavailable: fail closed for control calls.
        $ok = $false
    }
    $script:OwnerCache[$cacheKey] = [PSCustomObject]@{ At = $now; Ok = $ok }
    return $ok
}

function Invoke-YamabikoControl {
    param(
        [ValidateSet("GET", "POST")]
        [string]$Method = "GET",
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [int]$TimeoutSec = 5,
        [switch]$Raw
    )
    if (-not $Path.StartsWith("/")) { $Path = "/$Path" }
    $curlExe = $script:CurlPath
    if (-not $curlExe) { throw "System32 curl.exe 不可用，拒绝调用控制接口" }
    $useUnix = (Test-Path $ControlSock -PathType Leaf)
    if (-not $useUnix) {
        $coreProc = Get-YamabikoProcess
        if (-not $coreProc) { throw "核心进程未运行，拒绝调用控制接口 ($Method $Path)" }
        if (-not (Test-ListenerOwner -Port 9301 -ExpectedPid $coreProc.Id -ExpectedPath $ExePath)) {
            throw "127.0.0.1:9301 监听进程不是本目录 yamabiko.exe，拒绝调用控制接口 ($Method $Path)"
        }
    }
    if ($useUnix) {
        $argsList = @("-sS", "--noproxy", "*", "--max-time", "$TimeoutSec", "-X", $Method, "--unix-socket", $ControlSock, "-w", "`n%{http_code}", "http://localhost$Path")
    } else {
        $argsList = @("-sS", "--noproxy", "*", "--max-time", "$TimeoutSec", "-X", $Method, "-w", "`n%{http_code}", "$ControlBase$Path")
    }
    $outLines = & $curlExe @argsList 2>&1
    $exitCode = $LASTEXITCODE
    $text = ($outLines | Out-String).TrimEnd("`r", "`n")
    if ($exitCode -ne 0) {
        throw "控制接口调用失败 ($Method $Path, curl exit $exitCode): $text"
    }
    $lastNl = $text.LastIndexOf("`n")
    if ($lastNl -lt 0) {
        $codeStr = $text.Trim()
        $body = ""
    } else {
        $body = $text.Substring(0, $lastNl).TrimEnd("`r", "`n")
        $codeStr = $text.Substring($lastNl + 1).Trim()
    }
    $httpCode = 0
    [void][int]::TryParse($codeStr, [ref]$httpCode)
    if ($httpCode -lt 200 -or $httpCode -ge 300) {
        throw "控制接口返回 HTTP $httpCode ($Method $Path): $body"
    }
    if ($Raw) { return $body }
    if ([string]::IsNullOrWhiteSpace($body)) { return $null }
    return ($body | ConvertFrom-Json)
}

$CheckTaskName = "Yamabiko-V2rayN-NodeCheck"
$SilentVbsPath = Join-Path $BaseDir ".silent-run.vbs"
$LegacySilentVbsPath = Join-Path $BaseDir ".silent-check.vbs"
$RunRegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$RunRegName = "Yamabiko-V2rayN-Bridge"

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$Utf8Bom = New-Object System.Text.UTF8Encoding($true)

# region Helpers

function Get-State {
    $default = [ordered]@{
        firstRunNotified   = $false
        nodesHash          = ""
        nodesCount         = 0
        nodesEtag          = ""
        manifestEtag       = ""
        tunAddr            = ""
        autostart            = $null
        checkIntervalHours   = 24
        checkIntervalMinutes = 0
        lastCheck            = ""
        lastSyncStatus       = ""
        lastScriptUpdate     = ""
        lastScriptStatus     = ""
        lastManifestUpdate   = ""
        lastManifestStatus   = ""
        lastManifestCheck    = ""
        lastManifestUrl      = ""
        lastRealIpv4         = ""
        lastRealIpv4At       = ""
        lastSuccessfulSync   = ""
        lastUpdateStatus     = ""
        lastUpdateAt         = ""
        updateFailStreak     = 0
        managedFiles         = @()
        cachedNodes          = @()
        lastManifestSha256   = ""
        lastManagerVersion   = ""
        lastExeVersion       = ""
        badExeSha256         = ""
        meshScriptSha256     = ""
        meshExeSha256        = ""
        cloudAutostartConsent = $null
        cloudAllowMeshConsent = $null
        pendingCloudAutostart = $null
        pendingCloudAllowMesh = $null
        allowMesh            = $null
        lastMeshStartAttempt = ""
    }
    foreach ($candidate in @($StateFile, (Join-Path $BackupDir ".state.json.bak"), "$StateFile.bak")) {
        if (-not (Test-Path $candidate -PathType Leaf)) { continue }
        try {
            $loaded = Get-Content -Path $candidate -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($k in $default.Keys) {
                if ($null -eq $loaded.PSObject.Properties[$k]) {
                    $loaded | Add-Member -NotePropertyName $k -NotePropertyValue $default[$k]
                }
            }
            foreach ($n in @($loaded.cachedNodes)) {
                if ($n -and $n.PSObject.Properties["Password"]) {
                    $n.Password = Unprotect-DpapiText -Text ([string]$n.Password)
                }
            }
            return $loaded
        } catch {
            # Quarantine the corrupt file instead of silently resetting
            # to defaults (which would lose managedFiles/cachedNodes and
            # then be overwritten by the next Save-State).
            try {
                $stamp = (Get-Date).ToString("yyyyMMddHHmmss")
                Move-Item -Path $candidate -Destination "$candidate.corrupt-$stamp" -Force -ErrorAction Stop
            } catch { }
        }
    }
    return [PSCustomObject]$default
}

function Save-State {
    param([Parameter(Mandatory)]$State)
    # Encrypt cached node passwords at rest (DPAPI, current user) on a
    # serialized copy so callers keep using plaintext in memory; the
    # state file itself is also ACL-restricted below.
    $diskState = ($State | ConvertTo-Json -Depth 6) | ConvertFrom-Json
    foreach ($n in @($diskState.cachedNodes)) {
        if ($n -and $n.PSObject.Properties["Password"] -and $n.Password) {
            $n.Password = Protect-DpapiText -Text ([string]$n.Password)
        }
    }
    $json = $diskState | ConvertTo-Json -Depth 6
    # Atomic write: unique tmp in the same directory, keep the previous
    # good state as .bak, then replace. A crash mid-write can no longer
    # truncate .state.json, and concurrent writers cannot share a tmp.
    $tmp = "$StateFile.tmp.$PID." + [guid]::NewGuid().ToString("N")
    [System.IO.File]::WriteAllText($tmp, $json, $Utf8NoBom)
    Protect-PrivatePath -Path $tmp
    try {
        if (Test-Path $StateFile -PathType Leaf) {
            # File.Replace needs a real backup path: PowerShell turns
            # a $null third argument into "" and .NET throws
            # "path format illegal" (found on ASU, manager 2.20).
            # The backup lands in backups\ in the same atomic step.
            if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
            [System.IO.File]::Replace($tmp, $StateFile, (Join-Path $BackupDir ".state.json.bak"))
        } else {
            [System.IO.File]::Move($tmp, $StateFile)
        }
    } finally {
        if (Test-Path $tmp -PathType Leaf) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
    }
    Protect-PrivatePath -Path $StateFile
    Protect-PrivatePath -Path "$StateFile.bak"
}

function Enter-ManagerMutex {
    # One mutating manager at a time per install directory. Returns the
    # mutex on success, $null on timeout (caller decides to skip/abort).
    param([int]$TimeoutMs = 5000)
    if ($script:ManagerMutex) { return $script:ManagerMutex }
    $dirHash = (Get-StringHash -Text ([System.IO.Path]::GetFullPath($BaseDir).ToLowerInvariant())).Substring(0, 16)
    $mutex = New-Object System.Threading.Mutex($false, "Local\YamabikoManager-$dirHash")
    $acquired = $false
    try {
        $acquired = $mutex.WaitOne($TimeoutMs)
    } catch [System.Threading.AbandonedMutexException] {
        $acquired = $true
    }
    if (-not $acquired) {
        $mutex.Dispose()
        return $null
    }
    $script:ManagerMutex = $mutex
    return $mutex
}

function Exit-ManagerMutex {
    if ($script:ManagerMutex) {
        try { $script:ManagerMutex.ReleaseMutex() } catch { }
        $script:ManagerMutex.Dispose()
        $script:ManagerMutex = $null
    }
}

function Write-PidFile {
    # pid|startTimeUtcTicks|fullPath -- a bare pid is not an identity:
    # pids get reused, and killing by pid+name can hit unrelated
    # processes. Readers verify start time (and path where known).
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Proc, [string]$ExeFullPath = "")
    $ticks = ""
    try { $ticks = [string]$Proc.StartTime.ToUniversalTime().Ticks } catch { }
    $line = "$($Proc.Id)|$ticks|$ExeFullPath"
    $tmp = "$Path.tmp.$PID." + [guid]::NewGuid().ToString("N")
    [System.IO.File]::WriteAllText($tmp, $line, $Utf8NoBom)
    Move-Item -Path $tmp -Destination $Path -Force
}

function Read-PidFile {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path $Path -PathType Leaf)) { return $null }
    try {
        $raw = ((Get-Content -Path $Path -TotalCount 1 -ErrorAction Stop) -as [string]).Trim()
    } catch { return $null }
    $parts = $raw.Split("|")
    $pidVal = 0
    if (-not [int]::TryParse($parts[0].Trim(), [ref]$pidVal) -or $pidVal -le 0) { return $null }
    return [PSCustomObject]@{
        Pid       = $pidVal
        Ticks     = if ($parts.Count -gt 1) { $parts[1].Trim() } else { "" }
        ExePath   = if ($parts.Count -gt 2) { $parts[2].Trim() } else { "" }
        Legacy    = ($parts.Count -lt 2 -or [string]::IsNullOrWhiteSpace($parts[1]))
    }
}

function Test-ProcessIdentity {
    param([Parameter(Mandatory)]$Proc, [Parameter(Mandatory)]$Record)
    if ($Proc.HasExited) { return $false }
    if ($Record.Ticks) {
        try {
            $actual = [string]$Proc.StartTime.ToUniversalTime().Ticks
            # Allow 2s slack for clock granularity between writers.
            if ([Math]::Abs([int64]$actual - [int64]$Record.Ticks) -gt 20000000) { return $false }
        } catch { return $false }
    }
    return $true
}

function Write-UpdateLog {
    param([Parameter(Mandatory)][string]$Message)
    try {
        if ((Test-Path $UpdateLogPath -PathType Leaf) -and ((Get-Item $UpdateLogPath).Length -gt 524288)) {
            Move-Item -Path $UpdateLogPath -Destination "$UpdateLogPath.1" -Force -ErrorAction SilentlyContinue
        }
        $line = "[{0}] [manager {1}] {2}`r`n" -f (Get-Date).ToString("yyyy-MM-dd HH:mm:ss"), $ManagerVersion, (Sanitize-LogText -Text $Message -MaxLen 1000)
        if (-not (Test-Path $UpdateLogPath -PathType Leaf)) {
            [System.IO.File]::WriteAllText($UpdateLogPath, $line, $Utf8Bom)
        } else {
            [System.IO.File]::AppendAllText($UpdateLogPath, $line, $Utf8NoBom)
        }
    } catch { }
}

function Set-UpdateStatus {
    # Status is reported to the panel via the X-Update-Status header, so it
    # must stay short ASCII; the human-readable detail goes to update.log.
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][string]$Status,
        [string]$LogMessage = "",
        [switch]$IsFailure
    )
    $clean = ($Status -replace '[^\x20-\x7E]', '?')
    if ($clean.Length -gt 180) { $clean = $clean.Substring(0, 180) }
    $State.lastUpdateStatus = $clean
    $State.lastUpdateAt = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    if ($IsFailure) {
        $State.updateFailStreak = [int]$State.updateFailStreak + 1
    } elseif ($clean -like "ok*") {
        $State.updateFailStreak = 0
    }
    if ($LogMessage) { Write-UpdateLog -Message $LogMessage }
}

function Get-BackupPath {
    # Old-version backups live in backups\ next to the install, not
    # scattered beside the live files.
    param([Parameter(Mandatory)][string]$Path, [string]$Suffix = ".bak")
    return (Join-Path $BackupDir ((Split-Path -Leaf $Path) + $Suffix))
}

function Move-LegacyBackups {
    # Sweep pre-2.21 adjacent backup files (*.bak, *.bak2, *.bak-*)
    # from the install dir (and the Mesh subdir) into backups\.
    # Never overwrites: a name clash gets a timestamp suffix.
    try {
        $moved = 0
        foreach ($dir in @($BaseDir, (Join-Path $BaseDir "tsubasa-mesh"))) {
            if (-not (Test-Path $dir)) { continue }
            foreach ($f in @(Get-ChildItem -Path $dir -File -ErrorAction SilentlyContinue)) {
                if ($f.Name -notmatch '\.bak($|2$|[-_])') { continue }
                if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
                $dest = Join-Path $BackupDir $f.Name
                if (Test-Path $dest) {
                    $dest = Join-Path $BackupDir ($f.Name + "." + (Get-Date).ToString("yyyyMMddHHmmss"))
                }
                try { Move-Item -Path $f.FullName -Destination $dest -Force -ErrorAction Stop; $moved++ } catch { }
            }
        }
        if ($moved -gt 0) { Write-UpdateLog -Message "已把 $moved 个旧版备份文件移入 backups\ 文件夹" }
    } catch { }
}

function Rotate-FileBackup {
    # Keep the two most recent backups in backups\: <file>.bak and
    # <file>.bak2. Returns $true only when backups\<file>.bak now
    # holds the current file (or there was nothing to back up).
    # Callers MUST abort the overwrite on $false: proceeding would
    # make "rollback" restore a stale version.
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path $Path -PathType Leaf)) { return $true }
    $bak = Get-BackupPath -Path $Path -Suffix ".bak"
    $bak2 = Get-BackupPath -Path $Path -Suffix ".bak2"
    try {
        if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
        # Adopt legacy adjacent backups first so rotation order is kept.
        foreach ($pair in @(@("$Path.bak", $bak), @("$Path.bak2", $bak2))) {
            if ((Test-Path $pair[0] -PathType Leaf) -and -not (Test-Path $pair[1] -PathType Leaf)) {
                Move-Item -Path $pair[0] -Destination $pair[1] -Force -ErrorAction Stop
            }
        }
        if (Test-Path $bak -PathType Leaf) {
            Move-Item -Path $bak -Destination $bak2 -Force -ErrorAction Stop
        }
        Copy-Item -Path $Path -Destination $bak -Force -ErrorAction Stop
        return $true
    } catch {
        Write-UpdateLog -Message "备份轮换失败 $Path：$($_.Exception.Message)"
        return $false
    }
}

function Test-ScriptSelfTest {
    # Validate a candidate manager script WITHOUT executing it.
    # Running `candidate selftest` executes every top-level statement of
    # untrusted code before the switch at the bottom is reached, so the
    # old "self-check" was not a sandbox at all. Instead: parse the AST,
    # require the expected function definitions and a literal
    # $ManagerVersion, and return that version for the monotonicity
    # check. Combined with the now-mandatory SHA256 pin this is the
    # pre-replace gate; the script only ever runs after it is installed.
    param([Parameter(Mandatory)][string]$ScriptFile)
    try {
        $tokens = $null
        $parseErrs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptFile, [ref]$tokens, [ref]$parseErrs)
        if ($parseErrs -and $parseErrs.Count -gt 0) {
            return [PSCustomObject]@{ Ok = $false; Output = "parse error: $($parseErrs[0].Message)"; Version = "" }
        }
        $required = @("Sync-Manifest", "Update-SelfScript", "Invoke-CheckUpdate", "Start-WatchLoop", "Start-YamabikoCore", "Write-UpdateLog", "Rotate-FileBackup", "Assert-HttpsUrl", "Enter-ManagerMutex")
        $defined = @{}
        $version = ""
        $nodes = $ast.FindAll({
            param($n)
            $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -or
            $n -is [System.Management.Automation.Language.AssignmentStatementAst]
        }, $true)
        foreach ($node in $nodes) {
            if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
                $defined[$node.Name] = $true
            } elseif (-not $version) {
                $left = $node.Left
                if ($left -is [System.Management.Automation.Language.VariableExpressionAst] -and
                    $left.VariablePath.UserPath -eq "ManagerVersion" -and
                    $node.Right -is [System.Management.Automation.Language.CommandExpressionAst] -and
                    $node.Right.Expression -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    $version = [string]$node.Right.Expression.Value
                }
            }
        }
        $missing = @($required | Where-Object { -not $defined.ContainsKey($_) })
        if ($missing.Count -gt 0) {
            return [PSCustomObject]@{ Ok = $false; Output = "missing functions: $($missing -join ', ')"; Version = $version }
        }
        if ($version -notmatch '^\d+\.\d+$') {
            return [PSCustomObject]@{ Ok = $false; Output = "no literal ManagerVersion in candidate"; Version = "" }
        }
        return [PSCustomObject]@{ Ok = $true; Output = "AST OK manager $version"; Version = $version }
    } catch {
        return [PSCustomObject]@{ Ok = $false; Output = $_.Exception.Message; Version = "" }
    }
}

function Test-ForceFullSync {
    # Version/config lagging > 24h (or never synced): ignore the 304 etag
    # shortcut and the 15-minute manifest throttle, sync everything now.
    param([Parameter(Mandatory)]$State)
    if ($SkipSelfUpdate) { return $false }
    if ([string]::IsNullOrWhiteSpace([string]$State.lastSuccessfulSync)) { return $true }
    try {
        $last = [datetime]::Parse([string]$State.lastSuccessfulSync)
        return (((Get-Date) - $last).TotalHours -gt 24)
    } catch {
        return $true
    }
}

function Get-StringHash {
    param([string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        $hash = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hash)).Replace("-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-NormalizedScriptHash {
    param([string]$Text)
    # Strip UTF-8 BOM and normalize line endings so hosting differences don't trigger redundant updates
    $norm = $Text.TrimStart([char]0xFEFF).Replace("`r`n", "`n").Replace("`r", "`n")
    return Get-StringHash -Text $norm
}

function ConvertTo-WindowsArg {
    param([AllowEmptyString()][string]$Arg)
    if ($null -eq $Arg) { return '""' }
    if ($Arg.Length -gt 0 -and $Arg -notmatch '[\s"]') {
        return $Arg
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    foreach ($ch in $Arg.ToCharArray()) {
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            [void]$sb.Append('\', $backslashes * 2 + 1)
            [void]$sb.Append('"')
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append('\', $backslashes)
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append('\', $backslashes * 2)
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Ensure-SilentLauncher {
    $vbsLines = @(
        'Option Explicit',
        'Dim fso, sh, dir, ps, psExe, args, i, cmd',
        'Set fso = CreateObject("Scripting.FileSystemObject")',
        'Set sh = CreateObject("WScript.Shell")',
        'dir = fso.GetParentFolderName(WScript.ScriptFullName)',
        'ps = dir & "\manager.ps1"',
        'args = ""',
        'For i = 0 To WScript.Arguments.Count - 1',
        '    args = args & " " & """" & Replace(WScript.Arguments(i), """", """""") & """"',
        'Next',
        'psExe = sh.ExpandEnvironmentStrings("%WINDIR%") & "\System32\WindowsPowerShell\v1.0\powershell.exe"',
        'cmd = """" & psExe & """ -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File """ & ps & """" & args',
        'sh.Run cmd, 0, False'
    )
    $content = ($vbsLines -join "`r`n") + "`r`n"
    $needWrite = $true
    if (Test-Path $SilentVbsPath -PathType Leaf) {
        try {
            $existing = [System.IO.File]::ReadAllText($SilentVbsPath, [System.Text.Encoding]::ASCII)
            if ($existing -eq $content) { $needWrite = $false }
        } catch { }
    }
    if ($needWrite) {
        [System.IO.File]::WriteAllText($SilentVbsPath, $content, [System.Text.Encoding]::ASCII)
    }
    return $SilentVbsPath
}

function Invoke-SilentProcess {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [int]$TimeoutMs = 15000,
        [string]$StdinText = ""
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (($Arguments | ForEach-Object { ConvertTo-WindowsArg -Arg ([string]$_) }) -join " ")
    $psi.WorkingDirectory = $BaseDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    if ($StdinText) { $psi.RedirectStandardInput = $true }
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    if (-not $proc.Start()) {
        throw "Failed to start process: $FilePath"
    }
    if ($StdinText) {
        $proc.StandardInput.Write($StdinText)
        $proc.StandardInput.Close()
    }
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch { }
        throw "Process timed out after ${TimeoutMs}ms: $FilePath"
    }
    $proc.WaitForExit()
    $stdout = $outTask.GetAwaiter().GetResult()
    $stderr = $errTask.GetAwaiter().GetResult()
    $exitCode = $proc.ExitCode
    $proc.Dispose()
    return [PSCustomObject]@{
        ExitCode = $exitCode
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

function Start-HiddenPowerShellProcess {
    param(
        [Parameter(Mandatory)][string[]]$PsArgs
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:PowerShellExe
    $psi.Arguments = (($PsArgs | ForEach-Object { ConvertTo-WindowsArg -Arg ([string]$_) }) -join " ")
    $psi.WorkingDirectory = $BaseDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    if (-not $proc.Start()) {
        throw "Failed to start hidden PowerShell"
    }
    return $proc
}

function Start-DetachedProcess {
    # Start a console program fully detached from this console:
    # CREATE_NO_WINDOW + CREATE_NEW_PROCESS_GROUP, no console at all,
    # stdin from NUL, stdout/stderr redirected to files. Closing the
    # launching console can therefore never send CTRL_CLOSE_EVENT /
    # a terminated signal to the child (main proxy / Mesh).
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string]$Arguments = "",
        [string]$WorkingDirectory = "",
        [string]$StdOutFile = "",
        [string]$StdErrFile = ""
    )
    if (-not ("YamabikoDetached" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class YamabikoDetached
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string lpApplicationName, StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles,
        uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess,
        uint dwShareMode, ref SECURITY_ATTRIBUTES lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    private static IntPtr OpenHandle(string path, bool write)
    {
        var sa = new SECURITY_ATTRIBUTES();
        sa.nLength = Marshal.SizeOf(sa);
        sa.bInheritHandle = true;
        // GENERIC_WRITE=0x40000000 GENERIC_READ=0x80000000, share R/W, CREATE_ALWAYS=2 / OPEN_EXISTING=3
        IntPtr h = CreateFileW(path, write ? 0x40000000u : 0x80000000u, 0x3u,
            ref sa, write ? 2u : 3u, 0x80u, IntPtr.Zero);
        if (h == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFile " + path);
        return h;
    }

    public static int Start(string exe, string arguments, string workDir, string stdOutFile, string stdErrFile)
    {
        IntPtr hIn = IntPtr.Zero, hOut = IntPtr.Zero, hErr = IntPtr.Zero;
        try
        {
            hIn = OpenHandle("NUL", false);
            hOut = string.IsNullOrEmpty(stdOutFile) ? OpenHandle("NUL", true) : OpenHandle(stdOutFile, true);
            hErr = string.IsNullOrEmpty(stdErrFile) ? hOut : OpenHandle(stdErrFile, true);
            var si = new STARTUPINFO();
            si.cb = Marshal.SizeOf(si);
            si.dwFlags = 0x00000100 | 0x00000001; // STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW
            si.wShowWindow = 0; // SW_HIDE
            si.hStdInput = hIn;
            si.hStdOutput = hOut;
            si.hStdError = hErr;
            var cmd = new StringBuilder("\"" + exe + "\"" + (string.IsNullOrEmpty(arguments) ? "" : " " + arguments));
            PROCESS_INFORMATION pi;
            // CREATE_NO_WINDOW=0x08000000 | CREATE_NEW_PROCESS_GROUP=0x200
            // (DETACHED_PROCESS makes powershell.exe exit immediately;
            //  CREATE_NO_WINDOW gives no console at all, same isolation)
            bool ok = CreateProcessW(exe, cmd, IntPtr.Zero, IntPtr.Zero, true,
                0x08000000u | 0x00000200u, IntPtr.Zero,
                string.IsNullOrEmpty(workDir) ? null : workDir, ref si, out pi);
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcess " + exe);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return pi.dwProcessId;
        }
        finally
        {
            if (hIn != IntPtr.Zero) CloseHandle(hIn);
            if (hOut != IntPtr.Zero) CloseHandle(hOut);
            if (hErr != IntPtr.Zero && hErr != hOut) CloseHandle(hErr);
        }
    }
}
"@ | Out-Null
    }
    return [YamabikoDetached]::Start($FilePath, $Arguments, $WorkingDirectory, $StdOutFile, $StdErrFile)
}

function Write-Step {
    param(
        [Parameter(Mandatory)][string]$Message,
        [string]$Color = "Cyan"
    )
    if (-not $Silent) {
        $ts = (Get-Date).ToString("HH:mm:ss")
        Write-Host "[$ts] $(Sanitize-LogText -Text $Message)" -ForegroundColor $Color
    }
}

function Test-PublicIPv4 {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $false }
    $s = $Ip.Trim()
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($s, [ref]$addr)) { return $false }
    if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $b = $addr.GetAddressBytes()
    if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127) { return $false }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }
    if ($b[0] -ge 224) { return $false }
    return $true
}

function Get-DirectPublicIPv4 {
    param([switch]$Force)
    if ((-not $Force) -and $script:CachedRealIpv4) {
        return $script:CachedRealIpv4
    }
    if (-not $Force) {
        try {
            $st = Get-State
            if ($st.lastRealIpv4 -and (Test-PublicIPv4 -Ip $st.lastRealIpv4) -and $st.lastRealIpv4At) {
                $lastAt = [datetime]::Parse($st.lastRealIpv4At)
                if (((Get-Date) - $lastAt).TotalMinutes -lt 30) {
                    $script:CachedRealIpv4 = $st.lastRealIpv4
                    return $script:CachedRealIpv4
                }
            }
        } catch { }
    }

    $found = ""
    if ($script:CurlPath) {
        foreach ($ep in @("https://myip.ipip.net/ip", "https://ddns.oray.com/checkip")) {
            try {
                $res = Invoke-SilentProcess -FilePath $script:CurlPath -Arguments @("-4", "--noproxy", "*", "-fsS", "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "3", "--max-filesize", "4096", "--connect-timeout", "2", "--max-time", "3", $ep) -TimeoutMs 5000
                $out = if ($res.StdOut) { $res.StdOut } else { "" }
                if ($res.ExitCode -eq 0 -and $out -match '\b(\d{1,3}(?:\.\d{1,3}){3})\b') {
                    $cand = $matches[1]
                    if (Test-PublicIPv4 -Ip $cand) {
                        $found = $cand
                        break
                    }
                }
            } catch { }
        }
    }

    if (-not $found) {
        foreach ($ep in @("https://ddns.oray.com/checkip")) {
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                $req = [System.Net.HttpWebRequest]::Create($ep)
                $req.Method = "GET"
                $req.Proxy = [System.Net.GlobalProxySelection]::GetEmptyWebProxy()
                $req.Timeout = 2500
                $req.ReadWriteTimeout = 2500
                $resp = $req.GetResponse()
                try {
                    $buf = New-Object byte[] 4096
                    $nRead = $resp.GetResponseStream().Read($buf, 0, $buf.Length)
                    $txt = [System.Text.Encoding]::UTF8.GetString($buf, 0, $nRead)
                    if ($txt -match '\b(\d{1,3}(?:\.\d{1,3}){3})\b') {
                        $cand = $matches[1]
                        if (Test-PublicIPv4 -Ip $cand) {
                            $found = $cand
                            break
                        }
                    }
                } finally {
                    $resp.Close()
                }
            } catch { }
        }
    }

    if ($found) {
        $script:CachedRealIpv4 = $found
        try {
            $st = Get-State
            $st.lastRealIpv4 = $found
            $st.lastRealIpv4At = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            Save-State -State $st
        } catch { }
    }
    return $found
}

function ConvertTo-TomlString {
    param([AllowEmptyString()][string]$Value)
    # Escape backslash/quote AND every control character: a raw newline
    # in a cloud-supplied field would otherwise break out of the string
    # and inject arbitrary TOML keys into the core config.
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Value.ToCharArray()) {
        switch ($ch) {
            '\'  { [void]$sb.Append('\\') }
            '"'  { [void]$sb.Append('\"') }
            "`b" { [void]$sb.Append('\b') }
            "`t" { [void]$sb.Append('\t') }
            "`n" { [void]$sb.Append('\n') }
            "`f" { [void]$sb.Append('\f') }
            "`r" { [void]$sb.Append('\r') }
            default {
                if ([int]$ch -lt 0x20 -or [int]$ch -eq 0x7F) {
                    [void]$sb.Append(('\u{0:X4}' -f [int]$ch))
                } else {
                    [void]$sb.Append($ch)
                }
            }
        }
    }
    return '"' + $sb.ToString() + '"'
}

function ConvertFrom-TomlString {
    param([AllowEmptyString()][string]$Value)
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $Value.Length) {
        $ch = $Value[$i]
        if ($ch -eq '\' -and ($i + 1) -lt $Value.Length) {
            $n = $Value[$i + 1]
            switch ($n) {
                'n' { [void]$sb.Append("`n"); $i += 2 }
                'r' { [void]$sb.Append("`r"); $i += 2 }
                't' { [void]$sb.Append("`t"); $i += 2 }
                'b' { [void]$sb.Append("`b"); $i += 2 }
                'f' { [void]$sb.Append("`f"); $i += 2 }
                'u' {
                    if (($i + 5) -lt $Value.Length) {
                        $hex = $Value.Substring($i + 2, 4)
                        $code = 0
                        if ([int]::TryParse($hex, [System.Globalization.NumberStyles]::HexNumber, $null, [ref]$code)) {
                            [void]$sb.Append([char]$code); $i += 6
                        } else { [void]$sb.Append($n); $i += 2 }
                    } else { [void]$sb.Append($n); $i += 2 }
                }
                default { [void]$sb.Append($n); $i += 2 }
            }
        } else {
            [void]$sb.Append($ch); $i++
        }
    }
    return $sb.ToString()
}

function ConvertTo-OptionalBool {
    param([string]$Text)
    switch ($Text.Trim().ToLowerInvariant()) {
        "true"  { return $true }
        "1"     { return $true }
        "yes"   { return $true }
        "on"    { return $true }
        "false" { return $false }
        "0"     { return $false }
        "no"    { return $false }
        "off"   { return $false }
        default { return $null }
    }
}

function Parse-QueryString {
    param([string]$Query)
    $map = @{}
    if ([string]::IsNullOrWhiteSpace($Query)) { return $map }
    $q = $Query.TrimStart('?')
    foreach ($pair in ($q -split '&')) {
        if ($pair -eq "") { continue }
        $idx = $pair.IndexOf('=')
        if ($idx -ge 0) {
            $k = [uri]::UnescapeDataString($pair.Substring(0, $idx)).ToLowerInvariant()
            $v = [uri]::UnescapeDataString($pair.Substring($idx + 1))
        } else {
            $k = [uri]::UnescapeDataString($pair).ToLowerInvariant()
            $v = ""
        }
        $map[$k] = $v
    }
    return $map
}

function Parse-TsubasaNode {
    param(
        [Parameter(Mandatory)][string]$RawUri,
        [int]$Index = 0
    )
    try {
        if ($RawUri.Length -gt 4096) { return $null }
        $u = New-Object System.Uri($RawUri)
        if ($u.Scheme -ne "tsubasa") { return $null }
        if ([string]::IsNullOrWhiteSpace($u.Host) -or $u.Port -lt 1 -or $u.Port -gt 65535) { return $null }
        if (-not (Test-HostName -Value $u.Host)) { return $null }

        $pw = if ($u.UserInfo) { [uri]::UnescapeDataString($u.UserInfo) } else { "" }
        if (-not $pw -or $pw.Length -gt 512 -or $pw -match "[\x00-\x1F\x7F]") { return $null }
        $frag = if ($u.Fragment) { [uri]::UnescapeDataString($u.Fragment.TrimStart('#')).Trim() } else { "" }
        $frag = Sanitize-LogText -Text $frag -MaxLen 128
        if ([string]::IsNullOrWhiteSpace($frag)) {
            $frag = "node-$($Index + 1)"
        }
        # Avoid '=' inside exit name (yamabiko parses exits as "name=host:port")
        $frag = $frag.Replace('=', '-')

        $q = Parse-QueryString -Query $u.Query
        # Field allowlists mirror the panel's normalize_client_cfg /
        # App NodeConfig.parseImport. Unknown values reject the node
        # instead of being written verbatim into the core TOML.
        $transport = if ($q.ContainsKey("transport") -and $q["transport"]) { $q["transport"].ToLowerInvariant() } else { "udp" }
        if ($transport -notin @("auto", "udp", "tcp", "faketcp", "faketcp-auto")) { return $null }
        $obfs = if ($q.ContainsKey("obfs")) { $q["obfs"].ToLowerInvariant() } else { "" }
        if ($obfs -notin @("", "none", "tls", "quic", "dtls", "off")) { return $null }
        if ($obfs -eq "off") { $obfs = "none" }
        $look = if ($q.ContainsKey("look")) { $q["look"].ToLowerInvariant() } else { "" }
        if ($look -notin @("", "quic", "tls", "none")) { return $null }
        if ($look -eq "none") { $look = "" }
        $sni = if ($q.ContainsKey("sni") -and $q["sni"]) { $q["sni"].Trim() } elseif ($q.ContainsKey("look_name") -and $q["look_name"]) { $q["look_name"].Trim() } else { "" }
        if ($sni -and -not (Test-HostName -Value $sni)) { return $null }
        # Empty sni with look=quic is meaningful: core rotates its
        # built-in site pool. Never refill a fixed domain.
        $tunIp = if ($q.ContainsKey("ip") -and $q["ip"]) { $q["ip"].Trim() } else { "" }
        if ($tunIp) {
            if (-not (Test-TunAddr -Value $tunIp)) { return $null }
            if ($tunIp.ToLowerInvariant() -ne "none" -and $tunIp -notmatch '/') {
                $tunIp = "$tunIp/24"
            }
        }
        # Panel-pushed client config (paths/hello/pq/ports/hop): parse,
        # validate and carry through instead of silently dropping, so
        # Windows behaves like the App for the same subscription.
        $paths = 0
        if ($q.ContainsKey("paths") -and $q["paths"]) {
            if (-not [int]::TryParse($q["paths"], [ref]$paths) -or $paths -lt 1 -or $paths -gt 8) { return $null }
        }
        $hello = if ($q.ContainsKey("hello")) { $q["hello"].ToLowerInvariant() } else { "" }
        if ($hello -notin @("", "browser", "legacy")) { return $null }
        $pq = -1
        if ($q.ContainsKey("pq") -and $q["pq"] -ne "") {
            if (-not [int]::TryParse($q["pq"], [ref]$pq) -or $pq -notin @(0, 1)) { return $null }
        }
        $ports = ""
        if ($q.ContainsKey("ports") -and $q["ports"]) {
            if ($transport -in @("tcp", "faketcp")) { return $null }
            $portNums = @()
            foreach ($part in ($q["ports"] -split ",")) {
                $pn = 0
                if (-not [int]::TryParse($part.Trim(), [ref]$pn) -or $pn -lt 1 -or $pn -gt 65535) { return $null }
                if ($portNums -contains $pn) { return $null }
                $portNums += $pn
            }
            if ($portNums.Count -lt 1 -or $portNums.Count -gt 8) { return $null }
            $ports = ($portNums -join ",")
        }
        $hop = if ($q.ContainsKey("hop")) { $q["hop"].ToLowerInvariant().Trim() } else { "" }
        if ($hop -in @("off", "none")) { $hop = "" }
        if ($hop) {
            if ($hop -notmatch '^(\d{1,5})-(\d{1,5})$') { return $null }
            $hopLo = [int]$matches[1]; $hopHi = [int]$matches[2]
            if ($hopLo -lt 1 -or $hopHi -gt 65535 -or $hopLo -gt $hopHi) { return $null }
            $hop = "$hopLo-$hopHi"
        }

        # ports=443,16100 (dual-port migration): the core dials these
        # UDP ports of the server instead of only the link port. Parse,
        # validate and carry through; dropping it silently pinned
        # Windows to the main port while iOS already used 443.
        $ports = ""
        if ($q.ContainsKey("ports") -and $q["ports"]) {
            if ($transport -in @("tcp", "faketcp")) { return $null }
            $portNums = @()
            foreach ($part in ($q["ports"] -split ",")) {
                $pn = 0
                if (-not [int]::TryParse($part.Trim(), [ref]$pn) -or $pn -lt 1 -or $pn -gt 65535) { return $null }
                if ($portNums -contains $pn) { return $null }
                $portNums += $pn
            }
            if ($portNums.Count -lt 1 -or $portNums.Count -gt 8) { return $null }
            $ports = ($portNums -join ",")
        }

        $hostPart = if ($u.Host.Contains(':') -and -not $u.Host.StartsWith('[')) { "[$($u.Host)]" } else { $u.Host }
        $addr = "${hostPart}:$($u.Port)"
        # Ports join the profile key: server-ports is a global core
        # setting, so exits grouped into one config must share it.
        $profileKey = Get-StringHash -Text ("$pw`n$transport`n$obfs`n$look`n$sni`n$tunIp`n$paths`n$hello`n$pq`n$ports`n$hop")

        return [PSCustomObject]@{
            Name       = $frag
            Host       = $hostPart
            Port       = [int]$u.Port
            Addr       = $addr
            Password   = $pw
            Transport  = $transport
            Obfs       = $obfs
            Look       = $look
            Sni        = $sni
            TunAddr    = $tunIp
            Paths      = $paths
            Hello      = $hello
            Pq         = $pq
            Ports      = $ports
            Hop        = $hop
            ProfileKey = $profileKey
        }
    } catch {
        return $null
    }
}

function Read-TomlInfo {
    $info = [PSCustomObject]@{
        RawText         = ""
        SubscriptionUrl = ""
        Active          = ""
        Password        = ""
        TunAddr         = ""
        Exits           = @()
    }
    if (-not (Test-Path $ConfigPath)) {
        return $info
    }

    $raw = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8)
    $info.RawText = $raw
    $section = ""

    foreach ($line in ($raw -split "\r?\n")) {
        $trimmed = $line.Trim()
        if ($trimmed -eq "" -or $trimmed.StartsWith("#")) { continue }

        if ($trimmed -match '^\[([^\]]+)\]\s*$') {
            $section = $matches[1].Trim().ToLowerInvariant()
            continue
        }

        if ($section -eq "subscription" -and $trimmed -match '^url\s*=\s*"((?:\\.|[^"\\])*)"') {
            $info.SubscriptionUrl = (ConvertFrom-TomlString -Value $matches[1])
            continue
        }

        if ($section -eq "") {
            if ($trimmed -match '^active\s*=\s*"((?:\\.|[^"\\])*)"') {
                $info.Active = (ConvertFrom-TomlString -Value $matches[1])
            } elseif ($trimmed -match '^password\s*=\s*"((?:\\.|[^"\\])*)"') {
                $info.Password = (ConvertFrom-TomlString -Value $matches[1])
            } elseif ($trimmed -match '^tun-addr\s*=\s*"((?:\\.|[^"\\])*)"') {
                $info.TunAddr = (ConvertFrom-TomlString -Value $matches[1])
            } elseif ($trimmed -match '^exits\s*=\s*\[(.*)\]\s*$') {
                $inner = $matches[1]
                $ms = [regex]::Matches($inner, '"((?:\\.|[^"\\])*)"')
                $list = @()
                foreach ($m in $ms) {
                    $list += (ConvertFrom-TomlString -Value $m.Groups[1].Value)
                }
                $info.Exits = $list
            }
        }
    }
    return $info
}

function Test-ServerPortsDrift {
    param($Cfg, [object[]]$Nodes)
    # True when the active node's subscription ports= differs from the
    # server-ports already written in the toml. Without this, a manager
    # upgrade that newly learns ports= would never rewrite a healthy
    # config (subscription hash unchanged, connection healthy).
    if (-not $Cfg -or -not $Nodes -or $Nodes.Count -eq 0) { return $false }
    $active = $Nodes | Where-Object { $_.Name -eq $Cfg.Active } | Select-Object -First 1
    if (-not $active) { return $false }
    $want = ""
    if ($active.PSObject.Properties["Ports"] -and ([string]$active.Ports) -match '^\d{1,5}(,\d{1,5}){0,7}$') {
        $want = (([string]$active.Ports) -split "," | ForEach-Object { [int]$_ }) -join ","
    }
    $have = ""
    if ($Cfg.RawText -match '(?m)^server-ports\s*=\s*\[([0-9,\s]*)\]') {
        $have = (($matches[1] -split ",") | Where-Object { $_.Trim() -ne "" } | ForEach-Object { [int]$_.Trim() }) -join ","
    }
    return ($want -ne $have)
}

function Write-TomlForNode {
    param(
        [Parameter(Mandatory)]$SelectedNode,
        [Parameter(Mandatory)][object[]]$AllNodes,
        [Parameter(Mandatory)][string]$SubscriptionUrl,
        [string]$DefaultTunAddr = ""
    )

    # yamabiko SOCKS mode only supports exits/password (not nodes = [...]).
    # Group compatible nodes sharing the exact same ProfileKey into exits so mid-session failover stays safe;
    # all cloud nodes are cached in .state.json so Switch-Exit handles cross-profile switching seamlessly.
    # Ports are ALSO compared directly, not only via ProfileKey: cached
    # nodes written by an older manager carry a ProfileKey computed
    # without ports, and server-ports is global to the whole exits
    # group -- grouping a ports=443,16100 node with a plain node would
    # diffuse 443 trial dials onto a server that never opened it.
    $selectedPorts = ""
    if ($SelectedNode.PSObject.Properties["Ports"] -and ([string]$SelectedNode.Ports) -match '^\d{1,5}(,\d{1,5}){0,7}$') {
        $selectedPorts = (([string]$SelectedNode.Ports) -split "," | ForEach-Object { [int]$_ }) -join ","
    }
    $compatible = @($AllNodes | Where-Object {
        $nodePorts = ""
        if ($_.PSObject.Properties["Ports"] -and ([string]$_.Ports) -match '^\d{1,5}(,\d{1,5}){0,7}$') {
            $nodePorts = (([string]$_.Ports) -split "," | ForEach-Object { [int]$_ }) -join ","
        }
        $_.ProfileKey -eq $SelectedNode.ProfileKey -and $nodePorts -eq $selectedPorts
    })
    if ($compatible.Count -eq 0) {
        $compatible = @($SelectedNode)
    }

    $exitEntries = ($compatible | ForEach-Object { ConvertTo-TomlString -Value "$($_.Name)=$($_.Addr)" }) -join ", "
    $effectiveTunAddr = if ($SelectedNode.TunAddr) { $SelectedNode.TunAddr } else { $DefaultTunAddr }
    if ($effectiveTunAddr -and $effectiveTunAddr.ToLowerInvariant() -ne "none" -and $effectiveTunAddr -notmatch '/') {
        $effectiveTunAddr = "$effectiveTunAddr/24"
    }

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# yamabiko <-> v2rayN 配置 (SOCKS5 127.0.0.1:$SocksPort)")
    $lines.Add("# 注意：yamabiko SOCKS 模式仅支持 exits/password，跨协议节点由 manager.ps1 switch 自动切换")
    $lines.Add("")
    $lines.Add("password = " + (ConvertTo-TomlString -Value $SelectedNode.Password))
    $lines.Add("exits = [$exitEntries]")
    $lines.Add("active = " + (ConvertTo-TomlString -Value $SelectedNode.Name))
    $lines.Add("")
    if ($effectiveTunAddr -and $effectiveTunAddr.ToLowerInvariant() -ne "none") {
        $lines.Add("tun-addr = " + (ConvertTo-TomlString -Value $effectiveTunAddr))
    }
    $lines.Add("socks-listen = " + (ConvertTo-TomlString -Value "$SocksHost`:$SocksPort"))
    $lines.Add("control = " + (ConvertTo-TomlString -Value "127.0.0.1:9301"))
    $lines.Add("")
    $lines.Add("transport = " + (ConvertTo-TomlString -Value $SelectedNode.Transport))

    if ($SelectedNode.Transport -eq "tcp" -and -not [string]::IsNullOrWhiteSpace($SelectedNode.Sni)) {
        $lines.Add("tcp-sni = " + (ConvertTo-TomlString -Value $SelectedNode.Sni))
    }

    if ($SelectedNode.Look -eq "quic") {
        $lines.Add('look = "quic"')
        if (-not [string]::IsNullOrWhiteSpace($SelectedNode.Sni)) {
            $lines.Add("look-name = " + (ConvertTo-TomlString -Value $SelectedNode.Sni))
        }
    }

    if ($SelectedNode.Transport -in @("udp", "auto", "faketcp-auto")) {
        $nodePaths = 4
        if ($SelectedNode.PSObject.Properties["Paths"] -and [int]$SelectedNode.Paths -ge 1 -and [int]$SelectedNode.Paths -le 8) {
            $nodePaths = [int]$SelectedNode.Paths
        }
        $lines.Add("paths = $nodePaths")
    }
    if ($SelectedNode.PSObject.Properties["Hello"] -and $SelectedNode.Hello -in @("browser", "legacy")) {
        $lines.Add("hello = " + (ConvertTo-TomlString -Value ([string]$SelectedNode.Hello)))
    }
    if ($SelectedNode.PSObject.Properties["Pq"] -and [int]$SelectedNode.Pq -in @(0, 1)) {
        $lines.Add("pq = $([int]$SelectedNode.Pq)")
    }
    if ($SelectedNode.PSObject.Properties["Ports"] -and ([string]$SelectedNode.Ports) -match '^\d{1,5}(,\d{1,5}){0,7}$') {
        $lines.Add("ports = " + (ConvertTo-TomlString -Value ([string]$SelectedNode.Ports)))
    }
    if ($SelectedNode.PSObject.Properties["Hop"] -and ([string]$SelectedNode.Hop) -match '^\d{1,5}-\d{1,5}$') {
        $lines.Add("hop = " + (ConvertTo-TomlString -Value ([string]$SelectedNode.Hop)))
    }

    # Dual-port: core asks for a session at each listed UDP port and
    # routes by whichever answers, so 443-first with the main port as
    # fallback is safe even where 443 is not open yet.
    if ($SelectedNode.PSObject.Properties["Ports"] -and ([string]$SelectedNode.Ports) -match '^\d{1,5}(,\d{1,5}){0,7}$') {
        $portList = (([string]$SelectedNode.Ports) -split "," | ForEach-Object { [int]$_ }) -join ", "
        $lines.Add("server-ports = [$portList]")
    }

    $lines.Add("")
    $lines.Add("[fec]")
    $lines.Add("enabled = true")
    $lines.Add("")
    $lines.Add("[obfs]")
    if ($SelectedNode.Look -eq "quic" -or $SelectedNode.Obfs -eq "none") {
        $lines.Add("enabled = false")
    } else {
        $lines.Add("enabled = true")
        if ($SelectedNode.Obfs -eq "tls") {
            $lines.Add('prefix = "tls"')
        }
    }
    $lines.Add("")
    $lines.Add("[streams]")
    $lines.Add("tcp = true")
    $lines.Add("")
    $lines.Add("[route]")
    $lines.Add('domestic = "none"')
    $lines.Add("")
    $lines.Add("[subscription]")
    $lines.Add("url = " + (ConvertTo-TomlString -Value $SubscriptionUrl))

    $finalText = ($lines -join "`r`n") + "`r`n"
    Write-PrivateTextFile -Path $ConfigPath -Text $finalText -Encoding $Utf8NoBom
}

function Set-Autostart {
    param([bool]$Enabled)
    if ($Enabled) {
        $vbs = Ensure-SilentLauncher
        $cmd = "`"$script:WscriptExe`" //B //NoLogo `"$vbs`" start -Silent"
        New-ItemProperty -Path $RunRegPath -Name $RunRegName -Value $cmd -PropertyType String -Force | Out-Null
    } else {
        Remove-ItemProperty -Path $RunRegPath -Name $RunRegName -ErrorAction SilentlyContinue
    }
}

function Get-AutostartEnabled {
    $prop = Get-ItemProperty -Path $RunRegPath -Name $RunRegName -ErrorAction SilentlyContinue
    return ($null -ne $prop)
}

function Register-CheckTask {
    param(
        [int]$IntervalHours = 24,
        [int]$IntervalMinutes = 0
    )
    $mins = if ($IntervalMinutes -gt 0) { $IntervalMinutes } else { $IntervalHours * 60 }
    # Remove any legacy v2.4 .silent-check.vbs (GBK/Unicode path & AV issues)
    if (Test-Path $LegacySilentVbsPath -PathType Leaf) {
        Remove-Item -Path $LegacySilentVbsPath -Force -ErrorAction SilentlyContinue
    }
    $vbs = Ensure-SilentLauncher
    # Zero-flash wscript.exe fallback task (>= 60m); fast 1-5m polling runs inside the zero-flash watch loop
    $taskMins = [Math]::Max(60, [Math]::Min(10080, $mins))
    try {
        $actionObj = New-ScheduledTaskAction -Execute $script:WscriptExe `
            -Argument "//B //NoLogo `"$vbs`" check-update -Silent"
        $triggerObj = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($taskMins) `
            -RepetitionInterval (New-TimeSpan -Minutes $taskMins)
        $settingsObj = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Register-ScheduledTask -TaskName $CheckTaskName `
            -Action $actionObj `
            -Trigger $triggerObj `
            -Settings $settingsObj `
            -Description "Fallback check for cloud tsubasa nodes every ${taskMins}m (fast polling runs via watch loop)" `
            -Force | Out-Null
        return $true
    } catch {
        return $false
    }
}

function Get-WatchdogProcess {
    $rec = Read-PidFile -Path $WatchPidFile
    if (-not $rec) { return $null }
    $proc = Get-Process -Id $rec.Pid -ErrorAction SilentlyContinue
    if (-not $proc -or $proc.HasExited) { return $null }
    if ($proc.ProcessName -notlike "powershell*") { return $null }
    if (-not (Test-ProcessIdentity -Proc $proc -Record $rec)) { return $null }
    if ($rec.Legacy) {
        # Legacy bare-pid file: only claim it if the command line proves
        # it is this install's watchdog (pid reuse must not get an
        # unrelated PowerShell killed by `stop`).
        $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$($rec.Pid)" -ErrorAction SilentlyContinue
        $cmd = if ($cim) { [string]$cim.CommandLine } else { "" }
        if ($cmd -notlike "*$ScriptPath*" -or $cmd -notmatch '\bwatch\b') { return $null }
    }
    return $proc
}

function Stop-Watchdog {
    $wp = Get-WatchdogProcess
    if ($wp -and $wp.Id -ne $PID) {
        Stop-Process -Id $wp.Id -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $WatchPidFile -PathType Leaf) {
        Remove-Item -Path $WatchPidFile -Force -ErrorAction SilentlyContinue
    }
}

function Ensure-Watchdog {
    if ($Action -eq "watch") { return $true }
    if (Get-WatchdogProcess) { return $true }
    try {
        $wp = Start-HiddenPowerShellProcess -PsArgs @("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", $ScriptPath, "watch", "-Silent")
        Write-PidFile -Path $WatchPidFile -Proc $wp -ExeFullPath $ScriptPath
        return $true
    } catch {
        return $false
    }
}

function Get-DeviceId {
    $raw = ""
    try {
        $mg = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name "MachineGuid" -ErrorAction Stop).MachineGuid
        if ($mg) { $raw = "mg:$($mg.Trim().ToLowerInvariant())" }
    } catch { }
    if (-not $raw) {
        try {
            $uuid = (Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop).UUID
            if ($uuid -and $uuid -notmatch '^0+-$|^F+-') { $raw = "uuid:$($uuid.Trim().ToLowerInvariant())" }
        } catch { }
    }
    if (-not $raw) {
        $raw = "host:$($env:COMPUTERNAME)-$($env:USERDOMAIN)".ToLowerInvariant()
    }
    return "win-" + (Get-StringHash -Text $raw).Substring(0, 32)
}

function Clear-LocalCredentials {
    param([string]$SubscriptionUrl = "")
    if (-not $SubscriptionUrl) {
        try { $SubscriptionUrl = (Read-TomlInfo).SubscriptionUrl } catch { }
    }
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('password = ""')
    $lines.Add('exits = []')
    $lines.Add('active = ""')
    $lines.Add("")
    $lines.Add("socks-listen = `"$SocksHost`:$SocksPort`"")
    $lines.Add("control = `"http://127.0.0.1:9301`"".Replace("http://", ""))
    $lines.Add("")
    $lines.Add('transport = "udp"')
    $lines.Add("paths = 4")
    $lines.Add("")
    $lines.Add("[fec]")
    $lines.Add("enabled = true")
    $lines.Add("")
    $lines.Add("[obfs]")
    $lines.Add("enabled = true")
    $lines.Add("")
    $lines.Add("[streams]")
    $lines.Add("tcp = true")
    $lines.Add("")
    $lines.Add("[route]")
    $lines.Add('domestic = "none"')
    $lines.Add("")
    $lines.Add("[subscription]")
    $lines.Add("url = " + (ConvertTo-TomlString -Value $SubscriptionUrl))
    Write-PrivateTextFile -Path $ConfigPath -Text (($lines -join "`r`n") + "`r`n") -Encoding $Utf8NoBom
}

function Unregister-CheckTask {
    Unregister-ScheduledTask -TaskName $CheckTaskName -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $SilentVbsPath -PathType Leaf) {
        Remove-Item -Path $SilentVbsPath -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path $LegacySilentVbsPath -PathType Leaf) {
        Remove-Item -Path $LegacySilentVbsPath -Force -ErrorAction SilentlyContinue
    }
}

function Test-LocalPort {
    param([string]$HostName, [int]$Port)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($HostName, $Port, $null, $null)
        $ok = $async.AsyncWaitHandle.WaitOne(400)
        if ($ok -and $client.Connected) {
            $client.EndConnect($async)
            $client.Close()
            return $true
        }
        $client.Close()
        return $false
    } catch {
        return $false
    }
}

function Get-YamabikoProcess {
    # Identity = pid-file record (pid + start time) AND executable path
    # exactly equal to this install's yamabiko.exe. The old fallback
    # (path unavailable, or command line merely containing the config
    # file name) could claim another copy/user's process and later
    # Stop-Process -Force it.
    $expectedNorm = [System.IO.Path]::GetFullPath($ExePath)
    $rec = Read-PidFile -Path $PidFile
    if ($rec) {
        $proc = Get-Process -Id $rec.Pid -ErrorAction SilentlyContinue
        if ($proc -and (-not $proc.HasExited) -and (Test-ProcessIdentity -Proc $proc -Record $rec)) {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$($rec.Pid)" -ErrorAction SilentlyContinue
            $pPath = if ($cim -and $cim.ExecutablePath) { [string]$cim.ExecutablePath } elseif ($proc.Path) { [string]$proc.Path } else { "" }
            if ($pPath -and ([System.IO.Path]::GetFullPath($pPath) -ieq $expectedNorm)) {
                return $proc
            }
        }
    }
    $cims = Get-CimInstance Win32_Process -Filter "Name='yamabiko.exe'" -ErrorAction SilentlyContinue
    foreach ($c in $cims) {
        $pPath = [string]$c.ExecutablePath
        if (-not $pPath) { continue }
        # Mesh runs the same exe with mesh-client.toml: never claim it
        # as the main core (path alone cannot distinguish them).
        $pCmd = [string]$c.CommandLine
        if ($pCmd -match '(?i)mesh(-client)?\.toml') { continue }
        if ([System.IO.Path]::GetFullPath($pPath) -ieq $expectedNorm) {
            $matched = Get-Process -Id $c.ProcessId -ErrorAction SilentlyContinue
            if ($matched -and (-not $matched.HasExited)) { return $matched }
        }
    }
    return $null
}

function Wait-ConnectionReady {
    param([int]$TimeoutSeconds = 15)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $proc = Get-YamabikoProcess
        if (-not $proc -or $proc.HasExited) {
            return [PSCustomObject]@{ Connected = $false; Active = ""; Reason = "进程已退出" }
        }
        if ((Test-LocalPort -HostName $SocksHost -Port $SocksPort) -and
            (Test-ListenerOwner -Port $SocksPort -ExpectedPid $proc.Id -ExpectedPath $ExePath)) {
            try {
                $st = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 2
                if ($st -and $st.stats -and $st.stats.secured -eq $true) {
                    return [PSCustomObject]@{
                        Connected = $true
                        Active    = $st.active
                        Reason    = ""
                    }
                }
            } catch { }
        }
        Start-Sleep -Milliseconds 500
    }
    if (Test-LocalPort -HostName $SocksHost -Port $SocksPort) {
        return [PSCustomObject]@{ Connected = $false; Active = ""; Reason = "端口 $SocksPort 已监听，但隧道握手未完成" }
    }
    return [PSCustomObject]@{ Connected = $false; Active = ""; Reason = "等待连接超时（端口 $SocksPort 未监听）" }
}

function Test-CurrentConnection {
    $proc = Get-YamabikoProcess
    if (-not $proc -or $proc.HasExited) { return $false }
    if (-not (Test-LocalPort -HostName $SocksHost -Port $SocksPort)) { return $false }
    if (-not (Test-ListenerOwner -Port $SocksPort -ExpectedPid $proc.Id -ExpectedPath $ExePath)) { return $false }
    try {
        $st = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 2
        return ($st -and $st.stats -and $st.stats.secured -eq $true)
    } catch {
        return $false
    }
}

function Show-ResultPrompt {
    param(
        [bool]$Success,
        [string]$Message
    )
    if ($Silent) {
        try {
            Add-Type -AssemblyName System.Windows.Forms | Out-Null
            $icon = if ($Success) {
                [System.Windows.Forms.MessageBoxIcon]::Information
            } else {
                [System.Windows.Forms.MessageBoxIcon]::Error
            }
            [System.Windows.Forms.MessageBox]::Show($Message, "Yamabiko", [System.Windows.Forms.MessageBoxButtons]::OK, $icon) | Out-Null
        } catch { }
    } else {
        $color = if ($Success) { "Green" } else { "Red" }
        Write-Host $Message -ForegroundColor $color
        # Never block on Read-Host: a lingering foreground console invites
        # closing it, which used to drop the proxy/Mesh. The core runs
        # detached in the background; this window may close at any time.
        Write-Host "（已在后台运行，可直接关闭窗口）" -ForegroundColor $color
    }
}

function Get-YamabikoVersionInfo {
    if (-not (Test-Path $ExePath)) {
        return [PSCustomObject]@{ Version = ""; Generation = 0 }
    }
    try {
        $res = Invoke-SilentProcess -FilePath $ExePath -Arguments @("-version") -TimeoutMs 5000
        $out = ("$($res.StdOut) $($res.StdErr)").Trim()
        if ($out -match '(\d+)\.(\d+)') {
            return [PSCustomObject]@{
                Version    = "$($matches[1]).$($matches[2])"
                Generation = [int]$matches[1]
            }
        }
    } catch { }
    return [PSCustomObject]@{ Version = ""; Generation = 0 }
}

function Invoke-CurlHttpsBytes {
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutMs = 15000,
        [string]$IfNoneMatch = "",
        [hashtable]$HeadersMap = @{},
        [string[]]$ProxyArgs = @(),
        [int64]$MaxBytes = 67108864
    )
    if (-not $script:CurlPath) {
        throw "curl.exe not available"
    }
    $maxSec = [Math]::Max(5, [int][Math]::Ceiling($TimeoutMs / 1000.0))
    # Redirects are followed MANUALLY (no curl -L): every hop must stay
    # https (curl -L would happily downgrade to http), and the custom
    # X-* client headers must not leak to a different host. curl's
    # --proto/--proto-redir are belt-and-braces on top.
    $currentUrl = $Url
    $currentHeaders = $HeadersMap
    for ($hop = 0; $hop -le 5; $hop++) {
        $uri = Assert-HttpsUrl -Url $currentUrl -What "下载地址"
        $hdrTmp = [System.IO.Path]::GetTempFileName()
        $bodyTmp = [System.IO.Path]::GetTempFileName()
        try {
            $cArgs = @("-sS", "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "0",
                       "--max-filesize", [string]$MaxBytes,
                       "-D", $hdrTmp, "-o", $bodyTmp, "-w", "%{http_code}",
                       "--connect-timeout", "5", "--max-time", [string]$maxSec,
                       "-K", "-")
            if ($ProxyArgs -and $ProxyArgs.Count -gt 0) {
                $cArgs += $ProxyArgs
            }
            # URL (carries the subscription token) and custom headers go
            # through curl's stdin config, never the command line where
            # any same-user process list could read them.
            $cfgLines = New-Object System.Collections.Generic.List[string]
            $esc = { param($v) ([string]$v).Replace('\', '\\').Replace('"', '\"') }
            $cfgLines.Add('url = "' + (& $esc $currentUrl) + '"')
            $cfgLines.Add('user-agent = "yamabiko-manager/' + $ManagerVersion + '"')
            $cfgLines.Add('header = "Cache-Control: no-cache"')
            if (-not [string]::IsNullOrWhiteSpace($IfNoneMatch) -and $hop -eq 0) {
                if ($IfNoneMatch -match "[\r\n]") { throw "ETag 含非法字符" }
                $cfgLines.Add('header = "If-None-Match: ' + (& $esc $IfNoneMatch) + '"')
            }
            foreach ($hk in $currentHeaders.Keys) {
                $hv = [string]$currentHeaders[$hk]
                if (-not [string]::IsNullOrWhiteSpace($hv)) {
                    if ($hk -match "[\r\n:]" -or $hv -match "[\r\n]") { continue }
                    $cfgLines.Add('header = "' + (& $esc "${hk}: ${hv}") + '"')
                }
            }
            $res = Invoke-SilentProcess -FilePath $script:CurlPath -Arguments $cArgs -TimeoutMs (($maxSec + 5) * 1000) -StdinText (($cfgLines -join "`n") + "`n")
            $codeStr = if ($res.StdOut) { $res.StdOut.Trim() } else { "" }
            if ($res.ExitCode -ne 0) {
                throw "curl exited with code $($res.ExitCode)"
            }
            $statusCode = 0
            [void][int]::TryParse($codeStr, [ref]$statusCode)
            $headers = @{}
            if (Test-Path $hdrTmp -PathType Leaf) {
                $hdrText = [System.IO.File]::ReadAllText($hdrTmp, [System.Text.Encoding]::UTF8)
                $blocks = [regex]::Split($hdrText.Trim(), "(?:\r?\n){2,}") | Where-Object { $_ -match '^HTTP/' }
                $lastBlock = $blocks | Select-Object -Last 1
                if ($lastBlock) {
                    foreach ($line in ($lastBlock -split "\r?\n")) {
                        $idx = $line.IndexOf(':')
                        if ($idx -gt 0) {
                            $headers[$line.Substring(0, $idx).Trim().ToLowerInvariant()] = $line.Substring($idx + 1).Trim()
                        }
                    }
                }
            }
            if ($statusCode -in @(301, 302, 303, 307, 308)) {
                if (-not $headers.ContainsKey("location")) { throw "curl HTTP $statusCode without Location" }
                $next = [uri]::new($uri, [string]$headers["location"])
                [void](Assert-HttpsUrl -Url $next.AbsoluteUri -What "重定向地址")
                if ($next.Host -ine $uri.Host) {
                    # Cross-host: drop all custom client headers.
                    $currentHeaders = @{}
                }
                $currentUrl = $next.AbsoluteUri
                continue
            }
            if ($statusCode -eq 304) {
                return [PSCustomObject]@{ NotModified = $true; RawBytes = [byte[]]@(); Headers = @{}; Etag = $IfNoneMatch }
            }
            if ($statusCode -ne 200) {
                throw "curl HTTP status $codeStr"
            }
            $rawBytes = if (Test-Path $bodyTmp -PathType Leaf) { [System.IO.File]::ReadAllBytes($bodyTmp) } else { [byte[]]@() }
            if ($rawBytes.Length -gt $MaxBytes) { throw "下载内容超过上限 ($MaxBytes 字节)" }
            $etag = if ($headers.ContainsKey("etag")) { $headers["etag"] } else { "" }
            return [PSCustomObject]@{ NotModified = $false; RawBytes = $rawBytes; Headers = $headers; Etag = $etag }
        } finally {
            if (Test-Path $hdrTmp -PathType Leaf) { Remove-Item $hdrTmp -Force -ErrorAction SilentlyContinue }
            if (Test-Path $bodyTmp -PathType Leaf) { Remove-Item $bodyTmp -Force -ErrorAction SilentlyContinue }
        }
    }
    throw "重定向次数超过 5 次"
}

function Invoke-DotNetHttpsBytes {
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutMs = 15000,
        [string]$IfNoneMatch = "",
        [hashtable]$HeadersMap = @{},
        [switch]$BypassProxy,
        [int64]$MaxBytes = 67108864
    )
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    # Manual redirect handling, same rules as the curl path: https only
    # on every hop, custom headers dropped cross-host, 64MB body cap.
    $currentUrl = $Url
    $currentHeaders = $HeadersMap
    for ($hop = 0; $hop -le 5; $hop++) {
        $uri = Assert-HttpsUrl -Url $currentUrl -What "下载地址"
        $req = [System.Net.HttpWebRequest]::Create($uri)
        $req.Method = "GET"
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        $req.AllowAutoRedirect = $false
        if ($BypassProxy) {
            $req.Proxy = [System.Net.GlobalProxySelection]::GetEmptyWebProxy()
        }
        $req.Headers.Add("Cache-Control", "no-cache")
        $req.UserAgent = "yamabiko-manager/$ManagerVersion"
        if (-not [string]::IsNullOrWhiteSpace($IfNoneMatch) -and $hop -eq 0) {
            $req.Headers.Add("If-None-Match", $IfNoneMatch)
        }
        foreach ($hk in $currentHeaders.Keys) {
            $hv = [string]$currentHeaders[$hk]
            if (-not [string]::IsNullOrWhiteSpace($hv) -and $hk -notmatch "[\r\n:]" -and $hv -notmatch "[\r\n]") {
                $req.Headers.Add($hk, $hv)
            }
        }
        $resp = $null
        try {
            $resp = $req.GetResponse()
        } catch [System.Net.WebException] {
            $wresp = $_.Exception.Response
            if ($wresp -and [int]$wresp.StatusCode -eq 304) {
                $wresp.Close()
                return [PSCustomObject]@{ NotModified = $true; RawBytes = [byte[]]@(); Headers = @{}; Etag = $IfNoneMatch }
            }
            if ($wresp -and [int]$wresp.StatusCode -in @(301, 302, 303, 307, 308)) {
                $resp = $wresp
            } else {
                throw
            }
        }
        try {
            $statusCode = [int]$resp.StatusCode
            if ($statusCode -in @(301, 302, 303, 307, 308)) {
                $loc = $resp.Headers["Location"]
                if ([string]::IsNullOrWhiteSpace($loc)) { throw "HTTP $statusCode without Location" }
                $next = [uri]::new($uri, $loc)
                [void](Assert-HttpsUrl -Url $next.AbsoluteUri -What "重定向地址")
                if ($next.Host -ine $uri.Host) { $currentHeaders = @{} }
                $currentUrl = $next.AbsoluteUri
                continue
            }
            if ($statusCode -ne 200) { throw "HTTP status $statusCode" }
            $headers = @{}
            foreach ($k in $resp.Headers.AllKeys) {
                $headers[$k.ToLowerInvariant()] = $resp.Headers[$k]
            }
            $stream = $resp.GetResponseStream()
            $ms = New-Object System.IO.MemoryStream
            $buffer = New-Object byte[] 65536
            $total = 0
            while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $total += $read
                if ($total -gt $MaxBytes) { $ms.Dispose(); throw "下载内容超过上限 ($MaxBytes 字节)" }
                $ms.Write($buffer, 0, $read)
            }
            $rawBytes = $ms.ToArray()
            $ms.Dispose()
            $etag = if ($headers.ContainsKey("etag")) { $headers["etag"] } else { "" }
            return [PSCustomObject]@{ NotModified = $false; RawBytes = $rawBytes; Headers = $headers; Etag = $etag }
        } finally {
            if ($resp) { $resp.Close() }
        }
    }
    throw "重定向次数超过 5 次"
}

function Get-ActiveExitInfo {
    try {
        $cfg = Read-TomlInfo
        $actName = ""
        try {
            $st = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 2
            if ($st -and $st.active -and $st.stats -and $st.stats.secured -eq $true) {
                $actName = [string]$st.active
            }
        } catch { }
        if ([string]::IsNullOrWhiteSpace($actName) -and (Get-YamabikoProcess) -and (-not [string]::IsNullOrWhiteSpace($cfg.Active))) {
            $actName = $cfg.Active
        }
        if ([string]::IsNullOrWhiteSpace($actName)) { return $null }

        $addr = ""
        $prefix = "$actName="
        foreach ($entry in $cfg.Exits) {
            if ($entry -and $entry.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                $addr = $entry.Substring($prefix.Length).Trim()
                break
            }
        }
        $fam = ""
        if ($addr) {
            $colonCount = ([regex]::Matches($addr, ":")).Count
            if ($addr.StartsWith("[") -or $colonCount -ge 2) {
                $fam = "ipv6"
            } else {
                $fam = "ipv4"
            }
        } elseif ($actName.ToLowerInvariant().EndsWith("-v6")) {
            $fam = "ipv6"
        } else {
            $fam = "ipv4"
        }
        return [PSCustomObject]@{
            Node   = $actName
            Family = $fam
            Addr   = $addr
        }
    } catch {
        return $null
    }
}

function Report-ActiveExitToCloud {
    param(
        [Parameter(Mandatory)][string]$Url,
        [string]$Etag = ""
    )
    if ([string]::IsNullOrWhiteSpace($Url)) { return }
    try {
        [void](Download-HttpsBytes -Url $Url -TimeoutMs 6000 -IfNoneMatch $Etag -IncludeClientHeaders)
    } catch { }
}

function Download-HttpsBytes {
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutMs = 15000,
        [string]$IfNoneMatch = "",
        [switch]$IncludeClientHeaders,
        [int64]$MaxBytes = 67108864
    )
    [void](Assert-HttpsUrl -Url $Url -What "下载地址")
    $headersMap = @{}
    if ($IncludeClientHeaders) {
        $vi = Get-YamabikoVersionInfo
        if ($vi.Version) { $headersMap["X-Yamabiko-Version"] = $vi.Version }
        if ($vi.Generation -gt 0) { $headersMap["X-Yamabiko-Gen"] = [string]$vi.Generation }
        $headersMap["X-Manager-Version"] = $ManagerVersion
        try {
            $stHdr = Get-State
            if ($stHdr.lastUpdateStatus) { $headersMap["X-Update-Status"] = [string]$stHdr.lastUpdateStatus }
            if ($stHdr.lastUpdateAt) { $headersMap["X-Update-At"] = [string]$stHdr.lastUpdateAt }
        } catch { }
        if ($env:COMPUTERNAME) { $headersMap["X-Client-Host"] = $env:COMPUTERNAME }
        $devId = Get-DeviceId
        if ($devId) { $headersMap["X-Device-Id"] = $devId }
        $realV4 = Get-DirectPublicIPv4
        if ($realV4) { $headersMap["X-Real-Client-IPv4"] = $realV4 }
        $actInfo = Get-ActiveExitInfo
        if ($actInfo) {
            if ($actInfo.Node) { $headersMap["X-Active-Node"] = $actInfo.Node }
            if ($actInfo.Family) { $headersMap["X-Active-Family"] = $actInfo.Family }
            if ($actInfo.Addr) { $headersMap["X-Active-Addr"] = $actInfo.Addr }
        }
    }

    $lastErr = $null

    # Tier 1: Prefer existing local yamabiko SOCKS5 proxy (127.0.0.1:1081)
    if ($script:CurlPath -and (Test-LocalPort -HostName $SocksHost -Port $SocksPort)) {
        try {
            return Invoke-CurlHttpsBytes -Url $Url -TimeoutMs $TimeoutMs -IfNoneMatch $IfNoneMatch -HeadersMap $headersMap -ProxyArgs @("--socks5-hostname", "${SocksHost}:${SocksPort}") -MaxBytes $MaxBytes
        } catch {
            $lastErr = $_
        }
    }

    # Tier 2: System / IE HTTP proxy if configured
    $hasSysProxy = $false
    try {
        $targetUri = [uri]$Url
        $sysProxy = [System.Net.WebRequest]::GetSystemWebProxy()
        $proxyUri = $sysProxy.GetProxy($targetUri)
        if ($proxyUri -and ($proxyUri.AbsoluteUri -ne $targetUri.AbsoluteUri)) {
            $hasSysProxy = $true
        }
    } catch { }
    if ($hasSysProxy) {
        try {
            return Invoke-DotNetHttpsBytes -Url $Url -TimeoutMs $TimeoutMs -IfNoneMatch $IfNoneMatch -HeadersMap $headersMap -MaxBytes $MaxBytes
        } catch {
            $lastErr = $_
        }
    }

    # Tier 3: Direct fallback (bypass proxy)
    try {
        return Invoke-DotNetHttpsBytes -Url $Url -TimeoutMs $TimeoutMs -IfNoneMatch $IfNoneMatch -HeadersMap $headersMap -BypassProxy -MaxBytes $MaxBytes
    } catch {
        throw
    }
}

function Download-HttpsText {
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutMs = 15000,
        [string]$IfNoneMatch = "",
        [switch]$IncludeClientHeaders,
        [int64]$MaxBytes = 67108864
    )
    $dl = Download-HttpsBytes -Url $Url -TimeoutMs $TimeoutMs -IfNoneMatch $IfNoneMatch -IncludeClientHeaders:$IncludeClientHeaders -MaxBytes $MaxBytes
    if ($dl.NotModified) {
        return [PSCustomObject]@{
            NotModified = $true
            Body        = ""
            RawBytes    = [byte[]]@()
            Headers     = @{}
            Etag        = $dl.Etag
        }
    }
    $reader = New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(,$dl.RawBytes)), [System.Text.Encoding]::UTF8, $true)
    $body = $reader.ReadToEnd()
    $reader.Close()
    return [PSCustomObject]@{
        NotModified = $false
        Body        = $body
        RawBytes    = $dl.RawBytes
        Headers     = $dl.Headers
        Etag        = $dl.Etag
    }
}

function Get-BytesSha256 {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Resolve-SafeRelativePath {
    param([Parameter(Mandatory)][string]$RelPath)
    $norm = $RelPath.Trim().Replace('/', '\')
    if ([string]::IsNullOrWhiteSpace($norm)) { return $null }
    if ([System.IO.Path]::IsPathRooted($norm)) { return $null }
    if ($norm -match '^[a-zA-Z]:') { return $null }
    if ($norm -match '(^|\\)\.\.(\\|$)') { return $null }
    # ADS (file.ps1::$DATA), trailing dot/space (manager.ps1<space>),
    # and reserved device names must not alias a protected file past
    # the name checks below.
    if ($norm.Contains(":")) { return $null }
    foreach ($seg in $norm.Split('\')) {
        if ([string]::IsNullOrWhiteSpace($seg)) { return $null }
        if ($seg -ne $seg.TrimEnd('.', ' ')) { return $null }
        if ($seg -match '^(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$') { return $null }
        # 8.3 short names (MANAGE~1.PS1) alias protected files.
        if ($seg -match '~\d') { return $null }
    }

    $baseFull = [System.IO.Path]::GetFullPath($BaseDir).TrimEnd('\') + '\'
    try {
        $targetFull = [System.IO.Path]::GetFullPath((Join-Path $BaseDir $norm))
    } catch {
        # Corrupted state/manifest entry (illegal chars): skip it instead
        # of aborting the whole sync, which would also block self-update.
        return $null
    }
    if (-not $targetFull.StartsWith($baseFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $null
    }
    # Existing components must not be junctions/symlinks: a reparse
    # point inside BaseDir would let writes/deletes escape the tree.
    $walk = $BaseDir
    foreach ($seg in $targetFull.Substring($baseFull.Length).Split('\')) {
        $walk = Join-Path $walk $seg
        if (Test-Path $walk) {
            $item = Get-Item -Path $walk -Force -ErrorAction SilentlyContinue
            if ($item -and ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                return $null
            }
        } else { break }
    }
    $cleanRel = $targetFull.Substring($baseFull.Length)
    return [PSCustomObject]@{
        Relative = $cleanRel
        Full     = $targetFull
    }
}

function Test-HashMatchesFile {
    param(
        [Parameter(Mandatory)][byte[]]$Bytes,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [string]$Extension = ""
    )
    $want = $ExpectedSha256.Trim().ToLowerInvariant()
    if ((Get-BytesSha256 -Bytes $Bytes) -eq $want) {
        return $true
    }
    if ($Extension -in @(".ps1", ".bat", ".cmd", ".json", ".md", ".txt", ".toml")) {
        $reader = New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(,$Bytes)), [System.Text.Encoding]::UTF8, $true)
        $text = $reader.ReadToEnd()
        $reader.Close()
        $normHash = Get-NormalizedScriptHash -Text $text
        $noBomHash = Get-StringHash -Text $text.TrimStart([char]0xFEFF)
        if ($normHash -eq $want -or $noBomHash -eq $want) {
            return $true
        }
    }
    return $false
}

function Remove-EmptyParentDirs {
    param([string]$StartDir)
    $baseFull = [System.IO.Path]::GetFullPath($BaseDir).TrimEnd('\')
    $cur = $StartDir
    while ($cur -and ($cur.TrimEnd('\') -ine $baseFull) -and (Test-Path $cur)) {
        $curItem = Get-Item -Path $cur -Force -ErrorAction SilentlyContinue
        if ($curItem -and ($curItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { break }
        if (-not ([System.IO.Path]::GetFullPath($cur).StartsWith($baseFull + '\', [System.StringComparison]::OrdinalIgnoreCase))) { break }
        $items = Get-ChildItem -Path $cur -Force -ErrorAction SilentlyContinue
        if ($items.Count -gt 0) { break }
        Remove-Item -Path $cur -Force -ErrorAction SilentlyContinue
        $cur = Split-Path -Parent $cur
    }
}

function Sync-Manifest {
    param(
        [Parameter(Mandatory)][string]$ManifestUrl,
        [string]$ExpectedSha256 = "",
        [Parameter(Mandatory)]$State
    )

    $result = [PSCustomObject]@{
        SelfUpdated    = $false
        SelfHandled    = $false
        RestartNeeded  = $false
        ExeUpdated     = $false
        UpdatedCount   = 0
        DeletedCount   = 0
    }

    if ([string]::IsNullOrWhiteSpace($ManifestUrl)) {
        return $result
    }
    try {
        [void](Assert-HttpsUrl -Url $ManifestUrl -What "清单地址")
    } catch {
        $State.lastManifestStatus = "skipped: $($_.Exception.Message)"
        Save-State -State $State
        return $result
    }
    # Manifest hash: when the subscription pins it, it is mandatory and
    # remembered so the 304 path re-verifies against the same pin. (The
    # panel does not pin the manifest itself yet; every file inside it
    # is hash-mandatory below, which is the code-bearing part.)
    $manifestPin = ""
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
        $manifestPin = $ExpectedSha256.Trim().ToLowerInvariant()
        if ($manifestPin -notmatch '^[0-9a-f]{64}$') {
            $State.lastManifestStatus = "skipped: manifest sha256 pin malformed"
            Save-State -State $State
            return $result
        }
        $State.lastManifestSha256 = $manifestPin
    } elseif ($State.lastManifestSha256 -match '^[0-9a-f]{64}$') {
        $manifestPin = [string]$State.lastManifestSha256
    }

    $protectedNames = @(
        "yamabiko-v2rayn.toml",
        "yamabiko.exe",
        ".state.json",
        ".silent-run.vbs",
        ".silent-check.vbs",
        ".user-stopped",
        ".state.json.bak",
        "manager.ps1",
        "manager.ps1.bak",
        "manager.ps1.bak2",
        "manager-selftest.ps1",
        "yamabiko.exe.bak",
        "yamabiko.exe.bak2",
        "update.log",
        "update.log.1",
        "yamabiko.log",
        "yamabiko.log.err",
        "yamabiko.pid",
        "yamabiko-watch.pid",
        "backups\manager.ps1.bak",
        "backups\manager.ps1.bak2",
        "backups\yamabiko.exe.bak",
        "backups\yamabiko.exe.bak2",
        "backups\.state.json.bak",
        "tsubasa-mesh\key",
        "tsubasa-mesh\network",
        "tsubasa-mesh\map",
        "tsubasa-mesh\table",
        "tsubasa-mesh\mesh.toml",
        "tsubasa-mesh\mesh-client.toml",
        "tsubasa-mesh\mesh-name.txt"
    )

    try {
        $dl = Download-HttpsText -Url $ManifestUrl -TimeoutMs 15000 -IncludeClientHeaders -MaxBytes 2097152
        if ([string]::IsNullOrWhiteSpace($dl.Body)) {
            throw "清单内容为空"
        }
        if ($manifestPin) {
            if (-not (Test-HashMatchesFile -Bytes $dl.RawBytes -ExpectedSha256 $manifestPin -Extension ".json")) {
                throw "清单 SHA256 校验不匹配"
            }
        }

        $manifest = $dl.Body | ConvertFrom-Json
        $fileEntries = if ($null -ne $manifest.files) { @($manifest.files) } else { @() }
        $deleteEntries = if ($null -ne $manifest.delete) { @($manifest.delete) } else { @() }
        if ($fileEntries.Count -gt 200 -or $deleteEntries.Count -gt 200) {
            throw "清单条目过多（files=$($fileEntries.Count) delete=$($deleteEntries.Count)）"
        }

        # Process other files first, and manager.ps1 last so re-exec happens after everything is synced
        $regularFiles = @()
        $selfEntry = $null
        $seenPaths = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($fe in $fileEntries) {
            if ($null -eq $fe -or [string]::IsNullOrWhiteSpace($fe.path) -or [string]::IsNullOrWhiteSpace($fe.url)) {
                throw "清单存在无效的 files 项"
            }
            $resolved = Resolve-SafeRelativePath -RelPath ([string]$fe.path)
            if ($null -eq $resolved) {
                throw "非法文件路径：$($fe.path)"
            }
            if (-not $seenPaths.Add($resolved.Relative)) {
                throw "清单存在重复文件路径：$($resolved.Relative)"
            }
            [void](Assert-HttpsUrl -Url ([string]$fe.url) -What "文件下载地址 $($fe.path)")
            $feSha = if ($fe.sha256) { ([string]$fe.sha256).Trim().ToLowerInvariant() } else { "" }
            if ($feSha -notmatch '^[0-9a-f]{64}$') {
                # Hash is mandatory: without it any https host named in a
                # replaced/redirected manifest could serve arbitrary code.
                throw "清单文件缺少合法 SHA256，已拒绝整份清单：$($fe.path)"
            }
            $item = [PSCustomObject]@{
                Relative   = $resolved.Relative
                Full       = $resolved.Full
                Url        = ([string]$fe.url).Trim()
                Sha256     = $feSha
                Version    = if ($fe.version) { ([string]$fe.version).Trim() } else { "" }
                Generation = if ($fe.generation -match '^\d{1,9}$') { [int]$fe.generation } else { 0 }
            }
            if ($item.Relative -ieq "manager.ps1") {
                $selfEntry = $item
            } else {
                $regularFiles += $item
            }
        }

        $newManaged = New-Object System.Collections.Generic.List[string]
        $errorsList = New-Object System.Collections.Generic.List[string]
        # Two-phase apply: download+verify EVERY file into a staging
        # dir first; only then move them into place. A mid-sync failure
        # can no longer leave a mixed old/new file set.
        $stageDir = Join-Path $BaseDir (".sync-stage.$PID." + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
        Protect-PrivatePath -Path $stageDir -Directory
        $staged = @()
        $stageFailed = $false

        $allowedExts = @(".exe", ".ps1", ".bat", ".cmd", ".txt", ".md", ".json", ".toml", ".ico")
        foreach ($item in $regularFiles) {
            $ext = [System.IO.Path]::GetExtension($item.Relative).ToLowerInvariant()
            $relLower = $item.Relative.ToLowerInvariant()
            # Write-side protection: the manifest syncs client files, it
            # must never overwrite config/state/launcher/pid/log files
            # (yamabiko.exe is the one protected name it may update, via
            # the backup+rollback path below), drop DLLs for sideloading,
            # or plant arbitrary extensions.
            $writeBlocked = ""
            if (($protectedNames -contains $relLower) -and $relLower -ne "yamabiko.exe") {
                $writeBlocked = "受保护文件禁止清单覆盖"
            } elseif ($relLower -eq "tsubasa-mesh\yamabiko.exe") {
                # Mesh shares the main yamabiko.exe (scheme A layout);
                # a second copy only drifts out of version.
                $writeBlocked = "Mesh 共用主 yamabiko.exe，禁止清单下发重复副本"
            } elseif ($relLower -match '\.(bak|bak2|tmp|corrupt-\d+)$' -or $relLower -match '\.tmp\.|\.corrupt-') {
                $writeBlocked = "备份/临时文件禁止清单覆盖"
            } elseif ($ext -eq ".dll" -and $relLower -ne "wintun.dll") {
                # The one DLL the manifest may plant is wintun.dll
                # beside the shared exe: Mesh TUN loads it from
                # beside the executable and nowhere else (ASU
                # 2027-01-01: scheme A shared exe had no wintun.dll
                # next to it, Mesh exited instantly). Any other DLL
                # is still sideloading and stays blocked.
                $writeBlocked = "DLL 禁止清单下发（仅允许根目录 wintun.dll）"
            } elseif ($allowedExts -notcontains $ext -and $relLower -ne "wintun.dll") {
                $writeBlocked = "扩展名不在白名单：$ext"
            } elseif ($relLower -eq "yamabiko.exe" -and $State.badExeSha256 -and $item.Sha256 -eq ([string]$State.badExeSha256).ToLowerInvariant()) {
                $writeBlocked = "该 exe 版本此前连接失败已回滚，熔断拒绝重复下发（需发新版）"
            }
            if ($writeBlocked) {
                # Still listed in the manifest: keep it managed so the
                # disappeared-file cleanup below does not delete it.
                $newManaged.Add($item.Relative)
                $errorsList.Add("$($item.Relative): $writeBlocked")
                Set-UpdateStatus -State $State -Status "error:manifest-write-blocked $($item.Relative)" -IsFailure `
                    -LogMessage "清单写入被拦截：$($item.Relative)：$writeBlocked"
                continue
            }
            $newManaged.Add($item.Relative)

            # Skip download if local file already matches expected SHA256
            if (Test-Path $item.Full -PathType Leaf) {
                $curBytes = [System.IO.File]::ReadAllBytes($item.Full)
                if (Test-HashMatchesFile -Bytes $curBytes -ExpectedSha256 $item.Sha256 -Extension $ext) {
                    continue
                }
            }

            $tmpPath = Join-Path $stageDir ([guid]::NewGuid().ToString("N") + $ext)
            try {
                Write-Step "正在下载更新：$($item.Relative)..." "Yellow"
                $dlTimeout = if ($item.Relative -ieq "yamabiko.exe") { 90000 } else { 30000 }
                $fdl = Download-HttpsBytes -Url $item.Url -TimeoutMs $dlTimeout -MaxBytes $(if ($item.Relative -ieq "yamabiko.exe") { 67108864 } else { 8388608 })
                if ($fdl.RawBytes.Length -eq 0) {
                    throw "下载内容为空"
                }
                if (-not (Test-HashMatchesFile -Bytes $fdl.RawBytes -ExpectedSha256 $item.Sha256 -Extension $ext)) {
                    throw "SHA256 校验不匹配"
                }

                # Check if content actually differs from existing local file
                if (Test-Path $item.Full -PathType Leaf) {
                    $existingBytes = [System.IO.File]::ReadAllBytes($item.Full)
                    if ((Get-BytesSha256 -Bytes $existingBytes) -eq (Get-BytesSha256 -Bytes $fdl.RawBytes)) {
                        continue
                    }
                    if ($ext -in @(".ps1", ".bat", ".cmd")) {
                        $r1 = New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(,$existingBytes)), [System.Text.Encoding]::UTF8, $true)
                        $r2 = New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(,$fdl.RawBytes)), [System.Text.Encoding]::UTF8, $true)
                        $sameText = ((Get-NormalizedScriptHash -Text $r1.ReadToEnd()) -eq (Get-NormalizedScriptHash -Text $r2.ReadToEnd()))
                        $r1.Close(); $r2.Close()
                        if ($sameText) { continue }
                    }
                }

                if ($ext -eq ".ps1") {
                    $sr = New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(,$fdl.RawBytes)), [System.Text.Encoding]::UTF8, $true)
                    $txt = $sr.ReadToEnd(); $sr.Close()
                    $winTxt = $txt.TrimStart([char]0xFEFF).Replace("`r`n", "`n").Replace("`r", "`n").Replace("`n", "`r`n")
                    [System.IO.File]::WriteAllText($tmpPath, $winTxt, $Utf8Bom)
                    $tokens = $null; $parseErrs = $null
                    [System.Management.Automation.Language.Parser]::ParseFile($tmpPath, [ref]$tokens, [ref]$parseErrs) | Out-Null
                    if ($parseErrs -and $parseErrs.Count -gt 0) {
                        throw "语法校验失败：$($parseErrs[0].Message)"
                    }
                } elseif ($ext -in @(".bat", ".cmd")) {
                    $sr = New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(,$fdl.RawBytes)), [System.Text.Encoding]::UTF8, $true)
                    $txt = $sr.ReadToEnd(); $sr.Close()
                    $winTxt = $txt.TrimStart([char]0xFEFF).Replace("`r`n", "`n").Replace("`r", "`n").Replace("`n", "`r`n")
                    [System.IO.File]::WriteAllText($tmpPath, $winTxt, $Utf8NoBom)
                } else {
                    [System.IO.File]::WriteAllBytes($tmpPath, $fdl.RawBytes)
                }

                $isExeUpdate = ($item.Relative -ieq "yamabiko.exe")
                if ($isExeUpdate) {
                    if ($fdl.RawBytes.Length -lt 2 -or $fdl.RawBytes[0] -ne 0x4D -or $fdl.RawBytes[1] -ne 0x5A) {
                        throw "下载的 yamabiko.exe 不是 PE 文件（无 MZ 头）"
                    }
                    # Version monotonicity: never install an exe older
                    # than the running one or than the highest version
                    # ever installed here (rollback must not re-open a
                    # downgrade to a known-vulnerable build).
                    $curVi = Get-YamabikoVersionInfo
                    foreach ($floorVer in @($curVi.Version, [string]$State.lastExeVersion)) {
                        if ($item.Version -match '^\d+(\.\d+)+$' -and $floorVer -match '^\d+(\.\d+)+$' -and
                            [version]$item.Version -lt [version]$floorVer) {
                            throw "拒绝降级 yamabiko.exe：清单 $($item.Version) < 已装 $floorVer"
                        }
                    }
                    # Authenticode: a present-but-invalid signature is
                    # fatal. Unsigned is currently expected (no code
                    # signing certificate yet); the mandatory SHA256
                    # pin above is the gate until signing lands.
                    try {
                        $sig = Get-AuthenticodeSignature -FilePath $tmpPath
                        if ($sig.Status -notin @("Valid", "NotSigned")) {
                            throw "yamabiko.exe 签名状态异常：$($sig.Status)"
                        }
                        if ($sig.Status -eq "NotSigned") {
                            Write-UpdateLog -Message "yamabiko.exe 未签名（以清单 SHA256 钉扎为准）"
                        }
                    } catch {
                        if ($_.Exception.Message -like "*签名状态异常*") { throw }
                    }
                    # PE version resource (read without executing the
                    # candidate) must not contradict the manifest.
                    try {
                        $fv = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($tmpPath).FileVersion
                        if ($fv -and $item.Version -match '^\d+(\.\d+)+$' -and $fv -match '^\d+(\.\d+)+') {
                            if ([version]$matches[0] -lt [version]$item.Version) {
                                throw "yamabiko.exe 文件版本 $fv 低于清单版本 $($item.Version)，拒绝"
                            }
                        }
                    } catch {
                        if ($_.Exception.Message -like "*文件版本*") { throw }
                    }
                }
                if ($relLower -eq "wintun.dll") {
                    if ($fdl.RawBytes.Length -lt 2 -or $fdl.RawBytes[0] -ne 0x4D -or $fdl.RawBytes[1] -ne 0x5A) {
                        throw "下载的 wintun.dll 不是 PE 文件（无 MZ 头）"
                    }
                }
                $staged += [PSCustomObject]@{ Item = $item; Tmp = $tmpPath; RelLower = $relLower; IsExe = $isExeUpdate }
            } catch {
                $stageFailed = $true
                if (Test-Path $tmpPath) { Remove-Item $tmpPath -Force -ErrorAction SilentlyContinue }
                $errorsList.Add("$($item.Relative): $($_.Exception.Message)")
                Set-UpdateStatus -State $State -Status "error:verify-or-download $($item.Relative)" -IsFailure `
                    -LogMessage "文件更新失败，整批未应用、保留旧版，下次巡检自动重试：$($item.Relative)：$($_.Exception.Message)"
            }
        }

        # Apply phase (skipped entirely if any file failed staging).
        if (-not $stageFailed -and $staged.Count -gt 0) {
            $applied = @()
            # Mesh runs the same exe (and locks wintun.dll): stop it
            # before overwriting either, restart after the batch.
            $meshWasRunningApply = $false
            try {
                $needsMeshStop = @($staged | Where-Object { $_.IsExe -or $_.RelLower -eq "wintun.dll" }).Count -gt 0
                if ($needsMeshStop -and (Get-Command Test-MeshRunning -ErrorAction SilentlyContinue) -and (Test-MeshRunning)) {
                    $meshWasRunningApply = $true
                    Stop-MeshCompanion; Start-Sleep -Milliseconds 600
                }
            } catch { }
            try {
                foreach ($stg in $staged) {
                    $item = $stg.Item
                    # Re-verify no junction/symlink appeared since staging.
                    if ($null -eq (Resolve-SafeRelativePath -RelPath $item.Relative)) {
                        throw "应用前路径复核失败（联接点/符号链接）：$($item.Relative)"
                    }
                    $parentDir = Split-Path -Parent $item.Full
                    if (-not (Test-Path $parentDir)) {
                        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
                    }
                    if ($stg.IsExe) {
                        Stop-YamabikoCore -KeepCheckTask
                        Start-Sleep -Milliseconds 400
                        if (-not (Rotate-FileBackup -Path $ExePath)) {
                            throw "yamabiko.exe 备份失败，中止覆盖（保留旧版）"
                        }
                        Write-UpdateLog -Message "yamabiko.exe 更新前已备份（.bak/.bak2 保留最近 2 版）"
                    }
                    $rollbackCopy = ""
                    if (Test-Path $item.Full -PathType Leaf) {
                        $rollbackCopy = Join-Path $stageDir ("rollback-" + [guid]::NewGuid().ToString("N"))
                        Copy-Item -Path $item.Full -Destination $rollbackCopy -Force -ErrorAction Stop
                    }
                    Move-Item -Path $stg.Tmp -Destination $item.Full -Force -ErrorAction Stop
                    $applied += [PSCustomObject]@{ Item = $item; Rollback = $rollbackCopy; IsExe = $stg.IsExe }
                    if ($stg.RelLower -eq "tsubasa-mesh\start-mesh.ps1") {
                        try { $State.meshScriptSha256 = Get-BytesSha256 -Bytes ([System.IO.File]::ReadAllBytes($item.Full)) } catch { }
                        # A new Mesh script must retry immediately, not
                        # sit out the 15-minute keep-alive throttle.
                        try { $State.lastMeshStartAttempt = "" } catch { }
                    }
                    if ($stg.RelLower -eq "wintun.dll") {
                        try { $State.lastMeshStartAttempt = "" } catch { }
                    }
                    if ($stg.IsExe) {
                        $result.RestartNeeded = $true
                        $result.ExeUpdated = $true
                        if ($item.Version -match '^\d+(\.\d+)+$') { $State.lastExeVersion = $item.Version }
                    }
                    $result.UpdatedCount++
                }
                if ($meshWasRunningApply) {
                    # It was running, so Mesh is allowed here; bring
                    # it back on the new exe/DLL immediately.
                    try { $State.lastMeshStartAttempt = "" } catch { }
                    $script:CloudAllowMesh = $true
                    try { if (Get-Command Start-MeshCompanion -ErrorAction SilentlyContinue) { Start-MeshCompanion } } catch { }
                }
            } catch {
                # Roll back already-applied files so the set stays coherent.
                foreach ($ap in $applied) {
                    try {
                        if ($ap.Rollback -and (Test-Path $ap.Rollback -PathType Leaf)) {
                            Copy-Item -Path $ap.Rollback -Destination $ap.Item.Full -Force -ErrorAction Stop
                        } elseif (Test-Path $ap.Item.Full -PathType Leaf) {
                            Remove-Item $ap.Item.Full -Force -ErrorAction Stop
                        }
                    } catch { }
                }
                $result.RestartNeeded = $false
                $result.ExeUpdated = $false
                $result.UpdatedCount = 0
                if ($meshWasRunningApply) {
                    try { $State.lastMeshStartAttempt = "" } catch { }
                    $script:CloudAllowMesh = $true
                    try { if (Get-Command Start-MeshCompanion -ErrorAction SilentlyContinue) { Start-MeshCompanion } } catch { }
                }
                $errorsList.Add("apply: $($_.Exception.Message)")
                Set-UpdateStatus -State $State -Status "error:manifest-apply-rolled-back" -IsFailure `
                    -LogMessage "清单应用失败，已回滚本批文件：$($_.Exception.Message)"
            }
        }
        if (Test-Path $stageDir) { Remove-Item $stageDir -Recurse -Force -ErrorAction SilentlyContinue }

        # Deletions: explicit delete[] + files previously managed that disappeared from files[]
        $prevManaged = if ($null -ne $State.managedFiles) { @($State.managedFiles) } else { @() }
        $prevManagedSet = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($pm0 in $prevManaged) {
            $res0 = Resolve-SafeRelativePath -RelPath ([string]$pm0)
            if ($res0) { [void]$prevManagedSet.Add($res0.Relative) }
        }
        $toDelete = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($d in $deleteEntries) {
            if ([string]::IsNullOrWhiteSpace($d)) { continue }
            $res = Resolve-SafeRelativePath -RelPath ([string]$d)
            if ($null -eq $res) { continue }
            # Explicit delete[] may only remove files this manager
            # previously installed (managedFiles). Unmanaged user files
            # and identity files (e.g. tsubasa-mesh\mesh.toml) are
            # never deleted on the manifest's say-so.
            if (-not $prevManagedSet.Contains($res.Relative)) {
                Write-UpdateLog -Message "清单 delete 指向未托管文件，已拒绝：$($res.Relative)"
                continue
            }
            [void]$toDelete.Add($res.Relative)
        }
        foreach ($pm in $prevManaged) {
            if ([string]::IsNullOrWhiteSpace($pm)) { continue }
            $res = Resolve-SafeRelativePath -RelPath ([string]$pm)
            if ($null -eq $res) { continue }
            $stillInManifest = ($newManaged -contains $res.Relative) -or ($selfEntry -and $selfEntry.Relative -ieq $res.Relative)
            if (-not $stillInManifest) {
                [void]$toDelete.Add($res.Relative)
            }
        }

        foreach ($delRel in $toDelete) {
            if ($protectedNames -contains $delRel.ToLowerInvariant()) { continue }
            if ($delRel -match '(?i)\.(bak|bak2)$') { continue }
            $delFull = Join-Path $BaseDir $delRel
            if (Test-Path $delFull -PathType Leaf) {
                try {
                    Remove-Item -Path $delFull -Force -ErrorAction Stop
                    Remove-EmptyParentDirs -StartDir (Split-Path -Parent $delFull)
                    $result.DeletedCount++
                } catch {
                    $errorsList.Add("del $($delRel): $($_.Exception.Message)")
                }
            }
        }

        if ($selfEntry) {
            $result.SelfHandled = $true
            $newManaged.Add($selfEntry.Relative)
            $selfShaMatch = $false
            if ($selfEntry.Sha256 -and (Test-Path $ScriptPath -PathType Leaf)) {
                $localSelfBytes = [System.IO.File]::ReadAllBytes($ScriptPath)
                $selfShaMatch = Test-HashMatchesFile -Bytes $localSelfBytes -ExpectedSha256 $selfEntry.Sha256 -Extension ".ps1"
            }
            if (-not $selfShaMatch) {
                if (Update-SelfScript -ScriptUrl $selfEntry.Url -ExpectedSha256 $selfEntry.Sha256 -State $State) {
                    $result.SelfUpdated = $true
                    $result.UpdatedCount++
                } elseif ($State.lastScriptStatus -like "error:*") {
                    $errorsList.Add("manager.ps1: $($State.lastScriptStatus)")
                }
            } else {
                $State.lastScriptStatus = "up-to-date"
            }
        }

        $State.managedFiles = @($newManaged)
        if ($errorsList.Count -gt 0) {
            $State.lastManifestStatus = "partial/error: $($errorsList -join '; ')"
            Set-UpdateStatus -State $State -Status "error:manifest-partial ($($errorsList.Count) files)" -IsFailure `
                -LogMessage "清单同步部分失败（保留旧版，下次巡检重试）：$($errorsList -join '; ')"
        } elseif ($result.UpdatedCount -gt 0 -or $result.DeletedCount -gt 0) {
            $State.lastManifestUpdate = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            $State.lastManifestStatus = "synced (+$($result.UpdatedCount) / -$($result.DeletedCount))"
            $State.lastSuccessfulSync = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            Set-UpdateStatus -State $State -Status "ok:synced +$($result.UpdatedCount) -$($result.DeletedCount)" `
                -LogMessage "清单同步成功：更新 $($result.UpdatedCount) 个、删除 $($result.DeletedCount) 个文件"
        } else {
            $State.lastManifestStatus = "up-to-date ($($newManaged.Count) files)"
            $State.lastSuccessfulSync = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            if ((-not [string]$State.lastUpdateStatus) -or [string]$State.lastUpdateStatus -like "error:*" -or [string]$State.lastUpdateStatus -like "rollback:*") {
                Set-UpdateStatus -State $State -Status "ok:up-to-date" -LogMessage "清单同步恢复正常（已是最新）"
            }
        }
        Save-State -State $State
        return $result
    } catch {
        $State.lastManifestStatus = "error: $($_.Exception.Message)"
        Set-UpdateStatus -State $State -Status "error:manifest-sync" -IsFailure `
            -LogMessage "清单同步失败，保留旧版，下次巡检自动重试：$($_.Exception.Message)"
        Save-State -State $State
        return $result
    }
}

function Update-SelfScript {
    param(
        [Parameter(Mandatory)][string]$ScriptUrl,
        [string]$ExpectedSha256 = "",
        [Parameter(Mandatory)]$State
    )

    if ([string]::IsNullOrWhiteSpace($ScriptUrl)) {
        return $false
    }
    try {
        [void](Assert-HttpsUrl -Url $ScriptUrl -What "脚本地址")
    } catch {
        $State.lastScriptStatus = "skipped: $($_.Exception.Message)"
        Save-State -State $State
        return $false
    }
    if ($ExpectedSha256.Trim().ToLowerInvariant() -notmatch '^[0-9a-f]{64}$') {
        # Hash pin is mandatory for self-update: no pin, no replacement.
        $State.lastScriptStatus = "skipped: script sha256 pin required"
        Set-UpdateStatus -State $State -Status "error:manager-update-no-hash-pin" -IsFailure `
            -LogMessage "manager 更新被拒绝：下发未带合法 SHA256 钉扎"
        Save-State -State $State
        return $false
    }

    $tmpPath = Join-Path $BaseDir ("manager.ps1.tmp.$PID." + [guid]::NewGuid().ToString("N"))
    $bakPath = Get-BackupPath -Path $ScriptPath -Suffix ".bak"

    try {
        $dl = Download-HttpsText -Url $ScriptUrl -TimeoutMs 15000 -MaxBytes 4194304
        $remoteText = $dl.Body
        if ([string]::IsNullOrWhiteSpace($remoteText) -or $remoteText.Length -lt 500) {
            throw "下载内容为空或过短"
        }

        # Sanity check so an HTML error page never replaces manager.ps1
        if ($remoteText -notmatch 'yamabiko\.exe' -or $remoteText -notmatch 'ValidateSet') {
            throw "下载内容不是有效的 manager.ps1"
        }

        $remoteNormHash = Get-NormalizedScriptHash -Text $remoteText
        $localText = [System.IO.File]::ReadAllText($ScriptPath, [System.Text.Encoding]::UTF8)
        $localNormHash = Get-NormalizedScriptHash -Text $localText

        # Verify mandatory SHA-256 pinning (raw bytes, no-BOM, or normalized LF)
        if ($true) {
            $want = $ExpectedSha256.Trim().ToLowerInvariant()
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $rawBytesHash = ([System.BitConverter]::ToString($sha.ComputeHash($dl.RawBytes))).Replace("-", "").ToLowerInvariant()
            } finally {
                $sha.Dispose()
            }
            $rawNoBomHash = Get-StringHash -Text $remoteText.TrimStart([char]0xFEFF)
            if ($rawBytesHash -ne $want -and $remoteNormHash -ne $want -and $rawNoBomHash -ne $want) {
                throw "SHA256 校验不匹配"
            }
        }

        if ($remoteNormHash -eq $localNormHash) {
            $State.lastScriptStatus = "up-to-date"
            Save-State -State $State
            return $false
        }

        # Write temp file as UTF-8 BOM and verify PowerShell AST syntax before replacing
        $normalizedForWin = $remoteText.TrimStart([char]0xFEFF).Replace("`r`n", "`n").Replace("`r", "`n").Replace("`n", "`r`n")
        [System.IO.File]::WriteAllText($tmpPath, $normalizedForWin, $Utf8Bom)

        $tokens = $null
        $parseErrors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($tmpPath, [ref]$tokens, [ref]$parseErrors) | Out-Null
        if ($parseErrors -and $parseErrors.Count -gt 0) {
            throw "语法校验失败：$($parseErrors[0].Message)"
        }

        # Pre-replace validation WITHOUT executing the candidate (AST
        # only, see Test-ScriptSelfTest) plus version monotonicity:
        # candidate must be strictly newer than both the running
        # manager and the highest version ever installed here. Equal
        # version with different content is rejected too -- a hotfix
        # must bump the version, otherwise downgrade and hotfix are
        # indistinguishable.
        $preCheck = Test-ScriptSelfTest -ScriptFile $tmpPath
        if (-not $preCheck.Ok) {
            throw "新版 manager 静态校验失败，保留旧版：$($preCheck.Output)"
        }
        foreach ($floorVer in @($ManagerVersion, [string]$State.lastManagerVersion)) {
            if ($floorVer -match '^\d+\.\d+$' -and [version]$preCheck.Version -le [version]$floorVer) {
                throw "拒绝 manager 降级/同版替换：候选 $($preCheck.Version) <= 已装 $floorVer"
            }
        }
        Write-UpdateLog -Message "新版 manager 替换前静态校验通过：$($preCheck.Output)"

        # Backup current script (keep .bak/.bak2); abort if backup fails.
        if (-not (Rotate-FileBackup -Path $ScriptPath)) {
            throw "manager.ps1 备份失败，中止覆盖（保留旧版）"
        }
        Move-Item -Path $tmpPath -Destination $ScriptPath -Force

        # Post-replace static check of the installed copy; roll back on
        # failure, and only claim rollback when .bak was really restored.
        $postCheck = Test-ScriptSelfTest -ScriptFile $ScriptPath
        if (-not $postCheck.Ok) {
            $restored = $false
            if (Test-Path $bakPath -PathType Leaf) {
                try { Copy-Item -Path $bakPath -Destination $ScriptPath -Force -ErrorAction Stop; $restored = $true } catch { }
            }
            $State.lastScriptStatus = if ($restored) { "rollback: static check failed after replace" } else { "error: static check failed after replace, NO backup to restore" }
            Set-UpdateStatus -State $State -Status $(if ($restored) { "rollback:manager-selftest" } else { "error:manager-no-backup" }) -IsFailure `
                -LogMessage "新版 manager 替换后静态校验失败，$(if ($restored) { '已自动回滚 .bak' } else { '且无可用备份，未能回滚' })：$($postCheck.Output)"
            Save-State -State $State
            return $false
        }
        $State.lastManagerVersion = $preCheck.Version

        $State.lastScriptUpdate = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        $State.lastScriptStatus = "updated"
        Set-UpdateStatus -State $State -Status "ok:manager-updated" `
            -LogMessage "manager 已更新并通过替换后静态校验：$($postCheck.Output)（旧版备份在 backups\）"
        Save-State -State $State
        return $true
    } catch {
        if (Test-Path $tmpPath) { Remove-Item $tmpPath -Force -ErrorAction SilentlyContinue }
        $State.lastScriptStatus = "error: $($_.Exception.Message)"
        Set-UpdateStatus -State $State -Status "error:manager-update" -IsFailure `
            -LogMessage "manager 更新失败，保留旧版，下次巡检自动重试：$($_.Exception.Message)"
        Save-State -State $State
        return $false
    }
}

function Invoke-UpdatedSelf {
    if ($Action -eq "watch") {
        try {
            $wp = Start-HiddenPowerShellProcess -PsArgs @("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", $ScriptPath, "watch", "-Silent", "-SkipSelfUpdate")
            Write-PidFile -Path $WatchPidFile -Proc $wp -ExeFullPath $ScriptPath
        } catch { }
        exit 0
    }
    $argsList = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", $ScriptPath,
        $Action
    )
    if (-not [string]::IsNullOrWhiteSpace($Target)) {
        $argsList += $Target
    }
    if ($Silent) {
        $argsList = @("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", $ScriptPath, $Action)
        if (-not [string]::IsNullOrWhiteSpace($Target)) { $argsList += $Target }
        $argsList += @("-Silent", "-SkipSelfUpdate")
        if ($NotifyResult) { $argsList += "-NotifyResult" }
        try {
            [void](Start-HiddenPowerShellProcess -PsArgs $argsList)
        } catch { }
        exit 0
    }
    if ($Action -in @("start", "restart", "check-update", "watch")) {
        # Background actions must never resurrect a foreground console
        # after a self-update.
        $bgArgs = @("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", $ScriptPath, $Action)
        if (-not [string]::IsNullOrWhiteSpace($Target)) { $bgArgs += $Target }
        $bgArgs += @("-Silent", "-SkipSelfUpdate")
        if ($NotifyResult) { $bgArgs += "-NotifyResult" }
        try {
            [void](Start-HiddenPowerShellProcess -PsArgs $bgArgs)
        } catch { }
        exit 0
    }
    $argsList += "-SkipSelfUpdate"

    & $script:PowerShellExe @argsList
    exit $LASTEXITCODE
}


function Resolve-CloudBoolDirective {
    # Cloud directives that change local persistence/behaviour
    # (autostart, allow-mesh) need local confirmation: they apply only
    # when the user has confirmed that exact value on this machine
    # (status action prompts), or when they match the current local
    # state (no change). Otherwise the value is recorded as pending
    # and NOT applied. Returns $true/$false to apply, or $null.
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][ValidateSet("Autostart", "AllowMesh")][string]$Kind,
          $CloudValue, $CurrentValue)
    if ($null -eq $CloudValue) { return $null }
    $want = [bool]$CloudValue
    $consentProp = "cloud${Kind}Consent"
    $pendingProp = "pendingCloud${Kind}"
    $consent = $State.$consentProp
    if ($null -ne $consent -and [bool]$consent -eq $want) {
        $State.$pendingProp = $null
        return $want
    }
    if ($null -ne $CurrentValue -and [bool]$CurrentValue -eq $want) {
        $State.$consentProp = $want
        $State.$pendingProp = $null
        return $want
    }
    if ($null -eq $State.$pendingProp -or [bool]$State.$pendingProp -ne $want) {
        Write-UpdateLog -Message "云端请求修改 $Kind 为 $want，等待本地确认（运行 manager.ps1 status 确认），暂未应用"
    }
    $State.$pendingProp = $want
    return $null
}

function Confirm-PendingCloudDirectives {
    # Interactive (status action): ask the local user about pending
    # cloud directives and record consent. Never called silently.
    $state = Get-State
    $changed = $false
    foreach ($kind in @("Autostart", "AllowMesh")) {
        $pending = $state."pendingCloud$kind"
        if ($null -eq $pending) { continue }
        $label = if ($kind -eq "Autostart") { "开机自启" } else { "Mesh 组网" }
        $wantText = if ([bool]$pending) { "开启" } else { "关闭" }
        $answer = Read-Host "云端请求将「$label」设为$wantText，是否允许？(y/N)"
        if ($answer -match '^[yY]') {
            $state."cloud${kind}Consent" = [bool]$pending
            $state."pendingCloud$kind" = $null
            if ($kind -eq "Autostart") {
                Set-Autostart -Enabled ([bool]$pending)
                $state.autostart = [bool]$pending
            }
            Write-Host "[OK] 已允许云端将「$label」设为$wantText。" -ForegroundColor Green
        } else {
            $state."cloud${kind}Consent" = -not [bool]$pending
            $state."pendingCloud$kind" = $null
            Write-Host "已拒绝，本地「$label」保持不变；云端再次下发相同值将不再询问。" -ForegroundColor Yellow
        }
        $changed = $true
    }
    if ($changed) { Save-State -State $state }
}

function Fetch-CloudConfig {
    param(
        [Parameter(Mandatory)][string]$Url,
        [string]$IfNoneMatch = ""
    )

    [void](Assert-HttpsUrl -Url $Url -What "订阅地址")
    $dl = Download-HttpsText -Url $Url -TimeoutMs 15000 -IfNoneMatch $IfNoneMatch -IncludeClientHeaders -MaxBytes 2097152
    if ($dl.NotModified) {
        return [PSCustomObject]@{
            NotModified = $true
            Ok          = $true
            Etag        = $dl.Etag
        }
    }
    $body = $dl.Body
    $headers = $dl.Headers

    $autostart = $null
    # <MESH_COMPANION_BEGIN>
    $allowMesh = $null
    # <MESH_COMPANION_END>
    foreach ($hk in @("x-autostart", "x-auto-start", "x-yamabiko-autostart")) {
        if ($headers.ContainsKey($hk) -and -not [string]::IsNullOrWhiteSpace($headers[$hk])) {
            $parsed = ConvertTo-OptionalBool -Text $headers[$hk]
            if ($null -ne $parsed) { $autostart = $parsed; break }
        }
    }

    $scriptUrl = ""
    $scriptSha256 = ""
    $manifestUrl = ""
    $manifestSha256 = ""
    $tunAddr = ""
    $cloudStatus = ""
    $cloudMessage = ""
    $checkIntervalHours = 0
    $checkIntervalMinutes = 0
    if ($headers.ContainsKey("x-script-url") -and $headers["x-script-url"].Trim() -match '^https://') { $scriptUrl = $headers["x-script-url"].Trim() }
    if ($headers.ContainsKey("x-script-sha256")) { $scriptSha256 = $headers["x-script-sha256"].Trim() }
    if ($headers.ContainsKey("x-manifest-url") -and $headers["x-manifest-url"].Trim() -match '^https://') { $manifestUrl = $headers["x-manifest-url"].Trim() }
    if ($headers.ContainsKey("x-manifest-sha256")) { $manifestSha256 = $headers["x-manifest-sha256"].Trim() }
    if ($headers.ContainsKey("x-tsubasa-status")) { $cloudStatus = $headers["x-tsubasa-status"].Trim().ToLowerInvariant() }

    $rawNodes = @()
    $parsedNodes = @()
    $usedNames = @{}
    $idx = 0

    foreach ($line in ($body -split "\r?\n")) {
        $trimmed = $line.Trim()
        if ($trimmed -eq "") { continue }

        if ($trimmed -match '^#\s*(?:autostart|auto[-_]?start|startup)\s*[:=]\s*(true|false|1|0|yes|no|on|off)\s*$') {
            $autostart = ConvertTo-OptionalBool -Text $matches[1]
            continue
        }
        # <MESH_COMPANION_BEGIN>
        if ($trimmed -match '^#\s*allow[-_]?mesh\s*[:=]\s*(true|false|1|0|yes|no|on|off)\s*$') {
            $allowMesh = ConvertTo-OptionalBool -Text $matches[1]
            continue
        }
        # <MESH_COMPANION_END>
        if ($trimmed -match '^#\s*script[-_]?url\s*[:=]\s*(https://\S+)\s*$') {
            $scriptUrl = $matches[1].Trim()
            continue
        }
        if ($trimmed -match '^#\s*script[-_]?sha256\s*[:=]\s*([0-9a-fA-F]{64})\s*$') {
            $scriptSha256 = $matches[1].Trim().ToLowerInvariant()
            continue
        }
        if ($trimmed -match '^#\s*manifest[-_]?url\s*[:=]\s*(https://\S+)\s*$') {
            $manifestUrl = $matches[1].Trim()
            continue
        }
        if ($trimmed -match '^#\s*manifest[-_]?sha256\s*[:=]\s*([0-9a-fA-F]{64})\s*$') {
            $manifestSha256 = $matches[1].Trim().ToLowerInvariant()
            continue
        }
        if ($trimmed -match '^#\s*tun[-_]?addr\s*[:=]\s*(\S+)\s*$') {
            $candTun = $matches[1].Trim()
            if (Test-TunAddr -Value $candTun) { $tunAddr = $candTun }
            continue
        }
        if ($trimmed -match '^#\s*status\s*[:=]\s*(\S+)\s*$') {
            $cloudStatus = $matches[1].Trim().ToLowerInvariant()
            continue
        }
        if ($trimmed -match '^#\s*message\s*[:=]\s*(.+?)\s*$') {
            $cloudMessage = Sanitize-LogText -Text $matches[1].Trim() -MaxLen 300
            continue
        }
        if ($trimmed -match '^#\s*check[-_]?interval[-_]?hours\s*[:=]\s*(\d{1,5})\s*$') {
            $checkIntervalHours = [int]$matches[1]
            continue
        }
        if ($trimmed -match '^#\s*check[-_]?interval[-_]?minutes\s*[:=]\s*(\d{1,5})\s*$') {
            $checkIntervalMinutes = [int]$matches[1]
            continue
        }
        if ($trimmed.StartsWith("#")) { continue }

        if ($parsedNodes.Count -ge 500) { continue }
        if ($trimmed -match '^tsubasa://\S+') {
            $pn = Parse-TsubasaNode -RawUri $trimmed -Index $idx
            if ($null -ne $pn) {
                $baseName = $pn.Name
                if ($usedNames.ContainsKey($baseName)) {
                    $usedNames[$baseName] = $usedNames[$baseName] + 1
                    $pn.Name = "$baseName-$($usedNames[$baseName])"
                } else {
                    $usedNames[$baseName] = 1
                }
                $rawNodes += $trimmed
                $parsedNodes += $pn
                $idx++
            }
        }
    }

    $isDenied = $cloudStatus -in @("device_limit_exceeded", "disabled_or_quota_exceeded", "upgrade_required")
    $errText = ""
    if ($isDenied) {
        $errText = if ($cloudMessage) { $cloudMessage } elseif ($cloudStatus -eq "device_limit_exceeded") { "已超出设备数量限制，请联系管理员解绑" } elseif ($cloudStatus -eq "upgrade_required") { "请升级管理脚本后重试" } else { "该账号已禁用、过期或流量超额" }
    } elseif ($parsedNodes.Count -eq 0) {
        $errText = "云端未返回有效的 tsubasa:// 节点"
    }

    return [PSCustomObject]@{
        NotModified        = $false
        Ok                 = ($parsedNodes.Count -gt 0 -and -not $isDenied)
        Denied             = $isDenied
        Status               = $cloudStatus
        Message              = $cloudMessage
        CheckIntervalHours   = $checkIntervalHours
        CheckIntervalMinutes = $checkIntervalMinutes
        Etag                 = $dl.Etag
        ParsedNodes        = $parsedNodes
        NodesHash          = if ($rawNodes.Count -gt 0) { Get-StringHash -Text ($rawNodes -join "`n") } else { "" }
        Autostart          = $autostart
        # <MESH_COMPANION_BEGIN>
        AllowMesh          = $allowMesh
        # <MESH_COMPANION_END>
        TunAddr            = $tunAddr
        ScriptUrl          = $scriptUrl
        ScriptSha256       = $scriptSha256
        ManifestUrl        = $manifestUrl
        ManifestSha256     = $manifestSha256
        Error              = $errText
    }
}

function Get-DesiredCheckMinutes {
    param($Cloud)
    if ($Cloud -and $Cloud.CheckIntervalMinutes -gt 0) {
        return [Math]::Max(5, [Math]::Min(10080, [int]$Cloud.CheckIntervalMinutes))
    }
    if ($Cloud -and $Cloud.CheckIntervalHours -gt 0) {
        return [Math]::Max(5, [Math]::Min(10080, [int]$Cloud.CheckIntervalHours * 60))
    }
    return 1440
}

# endregion

# region Core Actions

# <MESH_COMPANION_BEGIN>
$script:CloudAllowMesh = $false

function Get-MeshDeviceName {
    param([string]$MeshDir)
    $nameFile = Join-Path $MeshDir "mesh-name.txt"
    if (Test-Path $nameFile -PathType Leaf) {
        try {
            $n = (Get-Content -Path $nameFile -TotalCount 1 -ErrorAction Stop).Trim()
            if ($n) { return $n }
        } catch { }
    }
    $tomlFile = Join-Path $MeshDir "mesh.toml"
    if (Test-Path $tomlFile -PathType Leaf) {
        try {
            $raw = Get-Content -Path $tomlFile -Raw -ErrorAction Stop
            if ($raw -match '(?m)^\s*name\s*=\s*"([^"]+)"') {
                $n = $matches[1].Trim()
                if ($n) { return $n }
            }
        } catch { }
    }
    if ($env:USERNAME -ieq "Asu") {
        return "win-asu"
    }
    return "win-$($env:COMPUTERNAME.ToLowerInvariant())"
    # (sanitized by caller before use in any command line)
}

function Get-MeshIdentityDir {
    # Identity files (key/network/map/table) sit either directly in
    # the Mesh dir (repo layout) or in a mesh\ subdir (legacy sibling
    # layout on ASU). Returns the dir holding "key", or $null.
    param([Parameter(Mandatory)][string]$MeshDir)
    if (Test-Path (Join-Path $MeshDir "key") -PathType Leaf) { return $MeshDir }
    $sub = Join-Path $MeshDir "mesh"
    if (Test-Path (Join-Path $sub "key") -PathType Leaf) { return $sub }
    return $null
}

function Sync-MeshIdentityToLocal {
    # Scheme A: Mesh lives in <install>\tsubasa-mesh and shares the
    # main yamabiko.exe. The legacy sibling ..\tsubasa-mesh is only a
    # migration source: copy its identity in when the local dir has
    # none; if both sides hold different identities, refuse to merge
    # (return $false) rather than silently switching device identity.
    param([Parameter(Mandatory)][string]$LocalMeshDir)
    $siblingDir = Join-Path (Split-Path -Parent $BaseDir) "tsubasa-mesh"
    if (-not (Test-Path $siblingDir)) { return $true }
    $srcId = Get-MeshIdentityDir -MeshDir $siblingDir
    if (-not $srcId) { return $true }
    $dstId = Get-MeshIdentityDir -MeshDir $LocalMeshDir
    if ($dstId) {
        try {
            $srcKey = Get-BytesSha256 -Bytes ([System.IO.File]::ReadAllBytes((Join-Path $srcId "key")))
            $dstKey = Get-BytesSha256 -Bytes ([System.IO.File]::ReadAllBytes((Join-Path $dstId "key")))
            if ($srcKey -ne $dstKey) {
                Write-Step "提示：本机 Mesh 身份与同级旧目录不一致，已停止自动迁移以免换设备身份，请人工确认保留哪一份。" "Yellow"
                Write-UpdateLog -Message "Mesh 身份冲突：本地 $dstId 与同级 $srcId 的 key 不同，拒绝合并"
                return $false
            }
        } catch { }
        return $true
    }
    try {
        if (-not (Test-Path $LocalMeshDir)) { New-Item -ItemType Directory -Path $LocalMeshDir -Force | Out-Null }
        foreach ($name in @("key", "network", "map", "table", "mesh-name.txt", "mesh.toml")) {
            $src = Join-Path $srcId $name
            if (-not (Test-Path $src -PathType Leaf)) { $src = Join-Path $siblingDir $name }
            $dst = Join-Path $LocalMeshDir $name
            if ((Test-Path $src -PathType Leaf) -and -not (Test-Path $dst -PathType Leaf)) {
                Copy-Item -Path $src -Destination $dst -Force -ErrorAction Stop
            }
        }
        Write-UpdateLog -Message "Mesh 身份已从同级旧目录迁移到 $LocalMeshDir（旧目录保留作备份）"
        Write-Step "Mesh 身份已迁移到安装目录内（tsubasa-mesh），与主程序共用 yamabiko.exe。" "Cyan"
        return $true
    } catch {
        Write-UpdateLog -Message "Mesh 身份迁移失败：$($_.Exception.Message)"
        return $false
    }
}

function Remove-DuplicateMeshExe {
    # Drop a leftover tsubasa-mesh\yamabiko.exe once the shared-exe
    # layout is active. Identical copy: delete. Different version:
    # park it in backups\ instead of destroying it.
    param([Parameter(Mandatory)][string]$LocalMeshDir)
    $dup = Join-Path $LocalMeshDir "yamabiko.exe"
    if (-not (Test-Path $dup -PathType Leaf)) { return }
    if (Test-ListenerOwner -Port 9302 -ExpectedPath $dup) { return }
    try {
        $same = $false
        if (Test-Path $ExePath -PathType Leaf) {
            $same = ((Get-BytesSha256 -Bytes ([System.IO.File]::ReadAllBytes($dup))) -eq
                     (Get-BytesSha256 -Bytes ([System.IO.File]::ReadAllBytes($ExePath))))
        }
        if ($same) {
            Remove-Item -Path $dup -Force -ErrorAction Stop
            Write-UpdateLog -Message "已删除重复的 tsubasa-mesh\yamabiko.exe（与主程序同一份）"
        } else {
            if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
            Move-Item -Path $dup -Destination (Join-Path $BackupDir "tsubasa-mesh-yamabiko.exe.bak") -Force -ErrorAction Stop
            Write-UpdateLog -Message "重复的 tsubasa-mesh\yamabiko.exe 版本不同，已移入 backups\"
        }
    } catch {
        Write-UpdateLog -Message "清理重复 Mesh exe 失败：$($_.Exception.Message)"
    }
}

function Ensure-MeshCompanion {
    param([object]$Cloud = $null)
    $localScript = Join-Path $BaseDir "tsubasa-mesh\start-mesh.ps1"
    $localMeshDir = Split-Path -Parent $localScript
    if (-not (Sync-MeshIdentityToLocal -LocalMeshDir $localMeshDir)) { return $null }
    if (Test-Path $localScript -PathType Leaf) {
        Remove-DuplicateMeshExe -LocalMeshDir $localMeshDir
        return $localScript
    }
    $manifestUrl = ""
    if ($null -ne $Cloud -and $Cloud.ManifestUrl) { $manifestUrl = ([string]$Cloud.ManifestUrl).Trim() }
    if ([string]::IsNullOrWhiteSpace($manifestUrl)) {
        Write-Step "提示：未找到 Mesh 组网脚本 tsubasa-mesh\start-mesh.ps1，且无可用下载地址，Mesh 组网未启动（不影响主代理）。" "Yellow"
        return $null
    }
    try {
        Write-Step "未找到 Mesh 组网脚本，正在自动下载 tsubasa-mesh..." "Cyan"
        $dl = Download-HttpsText -Url $manifestUrl -TimeoutMs 15000 -IncludeClientHeaders -MaxBytes 2097152
        $manifest = $dl.Body | ConvertFrom-Json
        $entry = $null
        foreach ($fe in @($manifest.files)) {
            if ($fe -and ([string]$fe.path).Replace("\", "/") -ieq "tsubasa-mesh/start-mesh.ps1") { $entry = $fe; break }
        }
        if ($null -eq $entry) {
            throw "更新清单中没有 tsubasa-mesh/start-mesh.ps1"
        }
        [void](Assert-HttpsUrl -Url ([string]$entry.url) -What "Mesh 脚本下载地址")
        if (([string]$entry.sha256).Trim().ToLowerInvariant() -notmatch '^[0-9a-f]{64}$') {
            throw "Mesh 脚本缺少合法 SHA256 钉扎，已拒绝下载"
        }
        $fdl = Download-HttpsBytes -Url ([string]$entry.url) -TimeoutMs 30000 -MaxBytes 1048576
        if ($fdl.RawBytes.Length -eq 0) { throw "下载内容为空" }
        if (-not (Test-HashMatchesFile -Bytes $fdl.RawBytes -ExpectedSha256 ([string]$entry.sha256) -Extension ".ps1")) {
            throw "SHA256 校验不匹配"
        }
        $meshDir = Split-Path -Parent $localScript
        if (-not (Test-Path $meshDir)) { New-Item -ItemType Directory -Path $meshDir -Force | Out-Null }
        $sr = New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(,$fdl.RawBytes)), [System.Text.Encoding]::UTF8, $true)
        $txt = $sr.ReadToEnd(); $sr.Close()
        $winTxt = $txt.TrimStart([char]0xFEFF).Replace("`r`n", "`n").Replace("`r", "`n").Replace("`n", "`r`n")
        $tmpPath = "$localScript.tmp.$PID." + [guid]::NewGuid().ToString("N")
        [System.IO.File]::WriteAllText($tmpPath, $winTxt, $Utf8Bom)
        $tokens = $null; $parseErrs = $null
        [System.Management.Automation.Language.Parser]::ParseFile($tmpPath, [ref]$tokens, [ref]$parseErrs) | Out-Null
        if ($parseErrs -and $parseErrs.Count -gt 0) {
            Remove-Item $tmpPath -Force -ErrorAction SilentlyContinue
            throw "脚本语法校验失败：$($parseErrs[0].Message)"
        }
        Move-Item -Path $tmpPath -Destination $localScript -Force
        try {
            $stPin = Get-State
            $stPin.meshScriptSha256 = Get-BytesSha256 -Bytes ([System.IO.File]::ReadAllBytes($localScript))
            Save-State -State $stPin
        } catch { }
        Write-Step "Mesh 组网脚本下载完成：$localScript" "Green"
        return $localScript
    } catch {
        Write-Step "提示：Mesh 组网脚本自动下载失败（$($_.Exception.Message)），Mesh 组网未启动，不影响主代理。可稍后重新运行启动脚本重试。" "Yellow"
        return $null
    }
}

function Test-MeshRunning {
    # 403 from /mesh also proves the control plane is up (yamabiko
    # 313.90), but only when the 9302 listener is really this
    # install's shared yamabiko.exe -- a squatter on 9302 (or a
    # legacy sibling-layout Mesh) must not count as "Mesh running"
    # under the scheme A layout.
    if (-not (Test-ListenerOwner -Port 9302 -ExpectedPath $ExePath)) { return $false }
    foreach ($u in @("http://127.0.0.1:9302/status", "http://127.0.0.1:9302/mesh")) {
        try {
            $null = Invoke-RestMethod -Uri $u -TimeoutSec 2
            return $true
        } catch {
            $resp = $_.Exception.Response
            if ($resp -and [int]$resp.StatusCode -eq 403) { return $true }
        }
    }
    return $false
}

function Start-MeshCompanion {
    param([object]$Cloud = $null)
    if ($null -ne $Cloud -and $null -ne $Cloud.AllowMesh) {
        $stConsent = Get-State
        # Current local state includes the persisted allowMesh from
        # the pre-consent manager (2.21-2.27): an install already
        # running Mesh matches a cloud "allow" and needs no prompt.
        $meshCurrent = if ((Test-MeshRunning) -or $stConsent.allowMesh -eq $true) { $true } else { $stConsent.cloudAllowMeshConsent }
        $applyMesh = Resolve-CloudBoolDirective -State $stConsent -Kind AllowMesh -CloudValue $Cloud.AllowMesh -CurrentValue $meshCurrent
        $script:CloudAllowMesh = ($null -ne $applyMesh -and [bool]$applyMesh)
        if ($null -ne $applyMesh) {
            # Persist so periodic check-update / watchdog rounds
            # (usually 304, never see allow-mesh) can keep Mesh up.
            $stConsent.allowMesh = [bool]$applyMesh
        }
        Save-State -State $stConsent
    } elseif (-not $script:CloudAllowMesh) {
        try {
            $stAllow2 = Get-State
            if ($stAllow2.cloudAllowMeshConsent -eq $false) {
                $script:CloudAllowMesh = $false
            } elseif ($stAllow2.allowMesh -eq $true -or $stAllow2.cloudAllowMeshConsent -eq $true) {
                $script:CloudAllowMesh = $true
            }
        } catch { }
    }
    if (-not $script:CloudAllowMesh) {
        return
    }
    $meshScript = Ensure-MeshCompanion -Cloud $Cloud
    if ([string]::IsNullOrWhiteSpace($meshScript)) {
        return
    }
    if (Test-MeshRunning) { return }
    # A legacy sibling-layout Mesh may still hold 9302 with its own
    # exe copy; stop it so the shared-exe Mesh can take over with
    # the migrated identity.
    Stop-MeshCompanion

    $meshName = Get-MeshDeviceName -MeshDir (Split-Path -Parent $meshScript)
    if ($meshName -notmatch '^[A-Za-z0-9._-]{1,64}$') {
        # mesh-name.txt is user-writable and the name lands on an
        # elevated command line: allowlist it, never interpolate raw.
        Write-UpdateLog -Message "Mesh 设备名不合法，已改用默认名：$meshName"
        $meshName = "win-$($env:COMPUTERNAME.ToLowerInvariant() -replace '[^a-z0-9._-]', '-')"
    }
    # The Mesh script runs elevated from a user-writable directory.
    # If we previously downloaded it under a manifest hash pin, refuse
    # elevation when the on-disk script no longer matches that pin
    # (tamper evidence). Pre-existing installs without a pin get one
    # recorded now (TOFU) so later tampering is caught; a full fix
    # needs the Mesh files in an admin-only directory (installer).
    try {
        $stMesh = Get-State
        $scriptHash = Get-BytesSha256 -Bytes ([System.IO.File]::ReadAllBytes($meshScript))
        if ($stMesh.meshScriptSha256 -and $scriptHash -ne ([string]$stMesh.meshScriptSha256).ToLowerInvariant()) {
            Write-Step "提示：Mesh 脚本与上次钉扎的哈希不一致，拒绝提权启动（不影响主代理）。如为正常更新，请重新同步客户端文件。" "Yellow"
            Write-UpdateLog -Message "Mesh 脚本哈希与钉扎不一致，拒绝提权：$meshScript"
            return
        }
        if (-not $stMesh.meshScriptSha256) {
            $stMesh.meshScriptSha256 = $scriptHash
            Save-State -State $stMesh
        }
        if (Test-Path $ExePath -PathType Leaf) {
            $exeHash = Get-BytesSha256 -Bytes ([System.IO.File]::ReadAllBytes($ExePath))
            if ($stMesh.meshExeSha256 -and $exeHash -ne ([string]$stMesh.meshExeSha256).ToLowerInvariant() -and
                -not ([string]$stMesh.lastManifestStatus -like "synced*")) {
                # Exe changed outside a manifest sync: do not elevate
                # it for Mesh until a legitimate sync re-pins it.
                Write-Step "提示：yamabiko.exe 与上次钉扎哈希不一致且非清单同步更新，拒绝提权启动 Mesh（不影响主代理）。" "Yellow"
                Write-UpdateLog -Message "yamabiko.exe 哈希与钉扎不一致，拒绝 Mesh 提权"
                return
            }
            if ($exeHash -ne ([string]$stMesh.meshExeSha256).ToLowerInvariant()) {
                $stMesh.meshExeSha256 = $exeHash
                Save-State -State $stMesh
            }
        }
    } catch { }
    Write-Step "正在随代理启动本机 Mesh 组网 ($meshName)..." "Cyan"
    try {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($isAdmin) {
            # CreateNoWindow hidden process: no console to close, nothing
            # for the Mesh child to inherit.
            [void](Start-HiddenPowerShellProcess -PsArgs @("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", $meshScript, "-Name", $meshName, "-Quiet"))
        } else {
            # Elevated launch must stay hidden too (UAC prompt still shows);
            # a visible elevated console was the window whose closing
            # terminated Mesh.
            $argsList = (@("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", $meshScript, "-Name", $meshName, "-Quiet") |
                ForEach-Object { ConvertTo-WindowsArg -Arg ([string]$_) }) -join " "
            Start-Process -FilePath $script:PowerShellExe -Verb RunAs -WindowStyle Hidden -ArgumentList $argsList | Out-Null
        }
    } catch {
        Write-Step "提示：Mesh 组网未启动（$($_.Exception.Message)），不影响主代理。" "Yellow"
    }
}

function Ensure-MeshCompanionRunning {
    # Periodic rounds must keep Mesh up on their own: previously only
    # the start/restart flow called Start-MeshCompanion, so a Mesh
    # that died (bad config, crash) stayed down forever while the
    # core kept passing every check (found on ASU 2027-01-01: config
    # fixed by manifest sync at 21:22, Mesh still down at 21:29
    # check because nothing ever invoked the start again).
    param([object]$Cloud = $null, [object]$State = $null)
    try {
        if (Test-Path $StoppedFlagFile -PathType Leaf) { return }
        $allow = $null
        if ($null -ne $Cloud -and $null -ne $Cloud.AllowMesh) {
            $allow = [bool]$Cloud.AllowMesh
        } elseif ($null -ne $State -and $null -ne $State.allowMesh) {
            $allow = [bool]$State.allowMesh
        } else {
            try {
                $stAllow3 = Get-State
                if ($null -ne $stAllow3.allowMesh) { $allow = [bool]$stAllow3.allowMesh }
            } catch { }
        }
        if ($allow -ne $true) { return }
        try { if ((Get-State).cloudAllowMeshConsent -eq $false) { return } } catch { }
        if ($null -ne $State -and ([string]$State.lastSyncStatus -like "denied*")) { return }
        if (Test-MeshRunning) { return }
        # Throttle start attempts: a persistently failing Mesh must
        # not spawn an elevated process (and possibly a UAC prompt)
        # every check round.
        $stMesh2 = Get-State
        if (-not [string]::IsNullOrWhiteSpace([string]$stMesh2.lastMeshStartAttempt)) {
            try {
                $lastTry = [datetime]::Parse([string]$stMesh2.lastMeshStartAttempt)
                if (((Get-Date) - $lastTry).TotalMinutes -lt 15) { return }
            } catch { }
        }
        $stMesh2.lastMeshStartAttempt = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        Save-State -State $stMesh2
        Write-UpdateLog -Message "巡检发现 Mesh 未运行，正在自动拉起"
        $script:CloudAllowMesh = $true
        Start-MeshCompanion -Cloud $Cloud
    } catch {
        try { Write-UpdateLog -Message "Mesh 自动拉起失败：$($_.Exception.Message)" } catch { }
    }
}

function Stop-MeshCompanion {
    # Quit whichever Mesh owns 9302, but only if it is a yamabiko.exe
    # from this install or the legacy sibling layout -- never POST
    # /quit at an unknown squatter.
    $owners = @($ExePath,
        (Join-Path $BaseDir "tsubasa-mesh\yamabiko.exe"),
        (Join-Path (Split-Path -Parent $BaseDir) "tsubasa-mesh\yamabiko.exe"))
    $isOurs = $false
    foreach ($cand in $owners) {
        if (Test-ListenerOwner -Port 9302 -ExpectedPath $cand) { $isOurs = $true; break }
    }
    if (-not $isOurs) { return }
    try {
        Invoke-RestMethod -Uri "http://127.0.0.1:9302/quit" -Method Post -TimeoutSec 2 | Out-Null
    } catch { }
    # /quit can be refused (403, control auth on some builds; seen on
    # ASU with the legacy sibling Mesh). Fall back to stopping the
    # verified listener process itself -- identity re-checked by
    # full exe path immediately before the kill.
    $deadline = (Get-Date).AddSeconds(8)
    $killed = $false
    while ((Get-Date) -lt $deadline) {
        $ownerPid = 0; $ownerPath = ""
        try {
            $conns = @(Get-NetTCPConnection -LocalAddress "127.0.0.1" -LocalPort 9302 -State Listen -ErrorAction Stop)
            foreach ($c in $conns) {
                $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$c.OwningProcess)" -ErrorAction SilentlyContinue
                $pPath = if ($cim) { [string]$cim.ExecutablePath } else { "" }
                if (-not $pPath) { continue }
                foreach ($cand in $owners) {
                    if ([System.IO.Path]::GetFullPath($pPath) -ieq [System.IO.Path]::GetFullPath($cand)) {
                        $ownerPid = [int]$c.OwningProcess; $ownerPath = $pPath; break
                    }
                }
                if ($ownerPid) { break }
            }
        } catch { }
        if (-not $ownerPid) { break }
        if (-not $killed) {
            Start-Sleep -Milliseconds 800
            try {
                Stop-Process -Id $ownerPid -Force -ErrorAction Stop
                Write-UpdateLog -Message "Mesh /quit 未生效，已停止 Mesh 进程 PID $ownerPid ($ownerPath)"
            } catch {
                Write-UpdateLog -Message "停止 Mesh 进程失败 PID $ownerPid：$($_.Exception.Message)（可能需要管理员权限）"
            }
            $killed = $true
        }
        Start-Sleep -Milliseconds 300
    }
}
# <MESH_COMPANION_END>

function Start-YamabikoCore {
    if (-not (Test-Path $ExePath)) {
        return [PSCustomObject]@{ Started = $false; Error = "未找到 yamabiko.exe：$ExePath" }
    }
    if (-not (Test-Path $ConfigPath)) {
        return [PSCustomObject]@{ Started = $false; Error = "未找到配置文件：$ConfigPath" }
    }

    $cfg = Read-TomlInfo
    if ($cfg.Exits.Count -eq 0 -or [string]::IsNullOrWhiteSpace($cfg.Password)) {
        return [PSCustomObject]@{ Started = $false; Error = "本地配置无可用节点或密码" }
    }

    $existing = Get-YamabikoProcess
    if ($existing) {
        return [PSCustomObject]@{ Started = $true; AlreadyRunning = $true; Pid = $existing.Id; Error = "" }
    }

    $corePid = 0
    try {
        # Detached from any console: closing a launcher window cannot
        # terminate the main proxy.
        $corePid = Start-DetachedProcess -FilePath $ExePath `
            -Arguments "-config `"$ConfigPath`"" `
            -WorkingDirectory $BaseDir `
            -StdOutFile $LogPath `
            -StdErrFile $ErrLogPath
    } catch {
        $proc = Start-Process -FilePath $ExePath `
            -ArgumentList "-config", "`"$ConfigPath`"" `
            -WorkingDirectory $BaseDir `
            -WindowStyle Hidden `
            -RedirectStandardOutput $LogPath `
            -RedirectStandardError $ErrLogPath `
            -PassThru
        $corePid = $proc.Id
    }

    $startedProc = Get-Process -Id $corePid -ErrorAction SilentlyContinue
    if ($startedProc) {
        Write-PidFile -Path $PidFile -Proc $startedProc -ExeFullPath $ExePath
    } else {
        Set-Content -Path $PidFile -Value $corePid -Encoding ASCII
    }
    Start-Sleep -Milliseconds 300
    $proc = Get-Process -Id $corePid -ErrorAction SilentlyContinue
    if (-not $proc -or $proc.HasExited) {
        $errDetail = ""
        if (Test-Path $ErrLogPath) {
            $errDetail = (Get-Content -Path $ErrLogPath -Tail 10 -ErrorAction SilentlyContinue) -join "`n"
        }
        return [PSCustomObject]@{ Started = $false; Error = "yamabiko 启动失败并退出。$errDetail" }
    }
    return [PSCustomObject]@{ Started = $true; AlreadyRunning = $false; Pid = $corePid; Error = "" }
}

function Stop-YamabikoCore {
    param([switch]$KeepCheckTask)

    $proc = Get-YamabikoProcess
    if ($proc) {
        try {
            Invoke-YamabikoControl -Method POST -Path "/quit" -TimeoutSec 2 -Raw | Out-Null
            Start-Sleep -Milliseconds 500
        } catch { }
        # Re-verify identity immediately before the force-kill: the
        # process could have exited and its pid been reused since.
        $recheck = Get-YamabikoProcess
        if ($recheck -and $recheck.Id -eq $proc.Id -and (-not $recheck.HasExited)) {
            Stop-Process -Id $recheck.Id -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path $PidFile) {
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    }
    if (-not $KeepCheckTask) {
        # <MESH_COMPANION_BEGIN>
        Stop-MeshCompanion
        # <MESH_COMPANION_END>
        Stop-Watchdog
        Unregister-CheckTask
    }
}

function Invoke-ExeRollback {
    # Restore yamabiko.exe.bak after the new exe failed, blacklist the
    # bad build's hash so the next sync does not re-download it into a
    # fail/rollback loop, and restart the core on the restored binary.
    param([Parameter(Mandatory)]$State, [string]$Reason = "connect failed", [switch]$NoBlacklist)
    $exeBak = Get-BackupPath -Path $ExePath -Suffix ".bak"
    if (-not (Test-Path $exeBak -PathType Leaf)) {
        $exeBak = Join-Path $BaseDir "yamabiko.exe.bak"
        if (-not (Test-Path $exeBak -PathType Leaf)) { return $false }
    }
    if (-not $NoBlacklist) {
        try {
            if (Test-Path $ExePath -PathType Leaf) {
                $State.badExeSha256 = Get-BytesSha256 -Bytes ([System.IO.File]::ReadAllBytes($ExePath))
            }
        } catch { }
    }
    $meshWasRunning = [bool](Get-Command Test-MeshRunning -ErrorAction SilentlyContinue) -and (Test-MeshRunning)
    if ($meshWasRunning) { Stop-MeshCompanion; Start-Sleep -Milliseconds 600 }
    Stop-YamabikoCore -KeepCheckTask
    Start-Sleep -Milliseconds 300
    try {
        Copy-Item -Path $exeBak -Destination $ExePath -Force -ErrorAction Stop
    } catch {
        Write-UpdateLog -Message "yamabiko.exe 回滚失败：$($_.Exception.Message)"
        return $false
    }
    $State.lastManifestStatus = "rollback: yamabiko.exe restored ($Reason)"
    Set-UpdateStatus -State $State -Status "rollback:exe-connect-failed" -IsFailure `
        -LogMessage "新版 yamabiko.exe $Reason，已自动回滚 .bak 并熔断该版本哈希"
    Save-State -State $State
    if ($meshWasRunning) {
        $script:CloudAllowMesh = $true
        try { if (Get-Command Start-MeshCompanion -ErrorAction SilentlyContinue) { Start-MeshCompanion } } catch { }
    }
    return $true
}

function Connect-WithFailover {
    param(
        [Parameter(Mandatory)][object[]]$Candidates,
        [Parameter(Mandatory)][string]$SubscriptionUrl,
        [string]$PreferredActive = "",
        [string]$DefaultTunAddr = ""
    )

    $ordered = @()
    if (-not [string]::IsNullOrWhiteSpace($PreferredActive)) {
        $pref = $Candidates | Where-Object { $_.Name -eq $PreferredActive } | Select-Object -First 1
        if ($pref) {
            $ordered += $pref
            $ordered += @($Candidates | Where-Object { $_.Name -ne $PreferredActive })
        } else {
            $ordered = $Candidates
        }
    } else {
        $ordered = $Candidates
    }

    # Bound failover: at most 20 candidates and 3 minutes total, so a
    # huge/abnormal node list cannot occupy the patrol for hours.
    if ($ordered.Count -gt 20) { $ordered = @($ordered | Select-Object -First 20) }
    $prevConfigText = ""
    if (Test-Path $ConfigPath -PathType Leaf) {
        try { $prevConfigText = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8) } catch { }
    }
    $failoverDeadline = (Get-Date).AddMinutes(3)
    $lastReason = ""
    for ($i = 0; $i -lt $ordered.Count; $i++) {
        if ((Get-Date) -gt $failoverDeadline) {
            $lastReason = "failover 总时长超过 3 分钟，已停止尝试剩余节点"
            break
        }
        $cand = $ordered[$i]
        $modeTag = if ($cand.Look -eq "quic") { " [QUIC拟态: $(if ($cand.Sni) { $cand.Sni } else { '自动轮换' })]" } else { "" }
        Write-Step "正在连接节点：$($cand.Name)$modeTag ($($i + 1)/$($ordered.Count))..." "Cyan"
        if ($cand.Look -eq "quic") {
            $vi = Get-YamabikoVersionInfo
            if ($vi.Generation -gt 0 -and $vi.Generation -lt 312) {
                Write-Step "警告：QUIC 浏览器拟态需要 yamabiko >= 312.25，当前本地版本为 $($vi.Version)" "Yellow"
            }
        }
        Write-TomlForNode -SelectedNode $cand -AllNodes $Candidates -SubscriptionUrl $SubscriptionUrl -DefaultTunAddr $DefaultTunAddr

        Stop-YamabikoCore -KeepCheckTask
        Start-Sleep -Milliseconds 350

        $startRes = Start-YamabikoCore
        if (-not $startRes.Started) {
            $lastReason = "$($cand.Name)：$($startRes.Error)"
            continue
        }

        $conn = Wait-ConnectionReady -TimeoutSeconds $PerNodeTimeoutSeconds
        if ($conn.Connected) {
            return [PSCustomObject]@{
                Connected  = $true
                Active     = $cand.Name
                TriedCount = ($i + 1)
                Reason     = ""
            }
        }
        $lastReason = "$($cand.Name)：$($conn.Reason)"
    }

    # All candidates failed: restore the previous config instead of
    # leaving the core configured for the last failing node.
    if ($prevConfigText) {
        try {
            Write-PrivateTextFile -Path $ConfigPath -Text $prevConfigText -Encoding $Utf8NoBom
            Stop-YamabikoCore -KeepCheckTask
            [void](Start-YamabikoCore)
        } catch { }
    }
    return [PSCustomObject]@{
        Connected  = $false
        Active     = ""
        TriedCount = $ordered.Count
        Reason     = if ($ordered.Count -gt 1) { "已依次尝试 $($ordered.Count) 个节点均失败（最后：$lastReason）" } else { $lastReason }
    }
}

function Start-Workflow {
    if (Test-Path $StoppedFlagFile -PathType Leaf) {
        Remove-Item $StoppedFlagFile -Force -ErrorAction SilentlyContinue
    }
    Protect-PrivatePath -Path $ConfigPath
    Protect-PrivatePath -Path $StateFile
    $state = Get-State
    $cfg = Read-TomlInfo
    $isManual = (-not $Silent)
    $shouldPrompt = $isManual -or $NotifyResult -or (-not [bool]$state.firstRunNotified)

    $state.lastCheck = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $cloud = $null
    $fetchErr = ""

    Write-Step "正在启动 Yamabiko 客户端 (manager $ManagerVersion)..." "Cyan"
    if (-not [string]::IsNullOrWhiteSpace($cfg.SubscriptionUrl)) {
        Write-Step "正在同步云端节点配置（优先现有代理，失败自动直连）..." "Cyan"
        try {
            $cloud = Fetch-CloudConfig -Url $cfg.SubscriptionUrl
            if (-not $cloud.Ok) {
                $fetchErr = $cloud.Error
            }
        } catch {
            $fetchErr = $_.Exception.Message
        }
    } else {
        $fetchErr = "yamabiko-v2rayn.toml 中未配置 [subscription].url"
    }

    # A denied account must not receive code updates: check Denied
    # BEFORE manifest/script sync (previously updates ran first).
    $manifestRes = $null
    if ($cloud -and $cloud.Denied) {
        Stop-YamabikoCore -KeepCheckTask
        Clear-LocalCredentials -SubscriptionUrl $cfg.SubscriptionUrl
        $state.nodesHash = ""
        $state.nodesCount = 0
        $state.cachedNodes = @()
        $state.lastSyncStatus = "denied ($($cloud.Status)): $($cloud.Error)"
        Save-State -State $state
        if ($shouldPrompt) {
            Show-ResultPrompt -Success $false -Message "无法连接！`n原因：$($cloud.Error)"
        }
        exit 1
    }
    # Sync manifest (add/update/delete directory files) and/or standalone script self-update
    if ($cloud -and (-not $SkipSelfUpdate)) {
        if (-not [string]::IsNullOrWhiteSpace($cloud.ManifestUrl)) {
            Write-Step "正在检查客户端文件更新..." "Cyan"
            $state.lastManifestUrl = $cloud.ManifestUrl
            $state.lastManifestCheck = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            $manifestRes = Sync-Manifest -ManifestUrl $cloud.ManifestUrl -ExpectedSha256 $cloud.ManifestSha256 -State $state
            if ($manifestRes.SelfUpdated) {
                Invoke-UpdatedSelf
            }
            if ($manifestRes.ExeUpdated) {
                # Re-fetch nodes with NEW yamabiko generation header so cross-gen upgrades hit the right port!
                try {
                    $reCloud = Fetch-CloudConfig -Url $cfg.SubscriptionUrl
                    if ($reCloud -and $reCloud.Ok) { $cloud = $reCloud }
                } catch { }
            }
        }
        if ((-not ($manifestRes -and $manifestRes.SelfHandled)) -and (-not [string]::IsNullOrWhiteSpace($cloud.ScriptUrl))) {
            if (Update-SelfScript -ScriptUrl $cloud.ScriptUrl -ExpectedSha256 $cloud.ScriptSha256 -State $state) {
                Invoke-UpdatedSelf
            }
        }
    }

    if ($cloud -and $cloud.TunAddr) {
        $state.tunAddr = $cloud.TunAddr
    }
    if ($cloud -and $cloud.Etag) {
        $state.nodesEtag = $cloud.Etag
    }

    # Sync Windows autostart if the cloud provided an explicit directive
    if ($cloud -and $null -ne $cloud.Autostart) {
        $applyAuto = Resolve-CloudBoolDirective -State $state -Kind Autostart -CloudValue $cloud.Autostart -CurrentValue (Get-AutostartEnabled)
        if ($null -ne $applyAuto) {
            Set-Autostart -Enabled ([bool]$applyAuto)
            $state.autostart = [bool]$applyAuto
        } else {
            $state.autostart = Get-AutostartEnabled
        }
    } else {
        $state.autostart = Get-AutostartEnabled
    }

    $conn = $null

    if ($cloud -and $cloud.Ok) {
        $state.cachedNodes = @($cloud.ParsedNodes)
        $desiredTun = if ($cloud.TunAddr) { $cloud.TunAddr } else { "" }
        if ($desiredTun -and $desiredTun.ToLowerInvariant() -ne "none" -and $desiredTun -notmatch '/') { $desiredTun = "$desiredTun/24" }
        $tunChanged = [bool]($desiredTun -and $desiredTun.ToLowerInvariant() -ne "none" -and $cfg.TunAddr -ne $desiredTun)
        $portsDrift = Test-ServerPortsDrift -Cfg $cfg -Nodes $cloud.ParsedNodes
        $nodesChanged = ($cloud.NodesHash -ne $state.nodesHash) -or ($cfg.Exits.Count -eq 0) -or [string]::IsNullOrWhiteSpace($cfg.Password) -or $tunChanged -or $portsDrift
        $alreadyHealthy = Test-CurrentConnection

        if ($alreadyHealthy -and (-not $nodesChanged)) {
            # Already connected on latest nodes: no restart needed
            Write-Step "当前节点 $($cfg.Active) 运行正常且配置已是最新。" "Green"
            $state.nodesCount = $cloud.ParsedNodes.Count
            $state.lastSyncStatus = "unchanged ($($cloud.ParsedNodes.Count) nodes)"
            Save-State -State $state
            $conn = [PSCustomObject]@{ Connected = $true; Active = $cfg.Active; Reason = "" }
        } else {
            # Nodes changed or not currently healthy: try nodes in order with automatic failover
            $preferred = if ($nodesChanged -and (-not $portsDrift)) { "" } else { $cfg.Active }
            $conn = Connect-WithFailover -Candidates $cloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -PreferredActive $preferred -DefaultTunAddr $cloud.TunAddr
            # Auto-rollback yamabiko.exe if upgraded binary failed to connect to ALL nodes
            if ((-not $conn.Connected) -and $manifestRes -and $manifestRes.ExeUpdated -and (Invoke-ExeRollback -State $state -Reason "连接全部节点失败")) {
                try {
                    $rbCloud = Fetch-CloudConfig -Url $cfg.SubscriptionUrl
                    if ($rbCloud -and $rbCloud.Ok) { $cloud = $rbCloud }
                } catch { }
                $conn = Connect-WithFailover -Candidates $cloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -DefaultTunAddr $cloud.TunAddr
            }
            $state.nodesHash = $cloud.NodesHash
            $state.nodesCount = $cloud.ParsedNodes.Count
            $state.lastSyncStatus = if ($conn.Connected) {
                "connected: $($conn.Active) ($($cloud.ParsedNodes.Count) nodes)"
            } else {
                "connect failed ($($cloud.ParsedNodes.Count) nodes)"
            }
            Save-State -State $state
        }
    } else {
        # Cloud fetch failed: fall back to existing local config
        $state.lastSyncStatus = "error: $fetchErr"
        Save-State -State $state

        $startRes = Start-YamabikoCore
        if (-not $startRes.Started) {
            $conn = [PSCustomObject]@{ Connected = $false; Active = ""; Reason = "$($startRes.Error)（云端拉取：$fetchErr）" }
        } else {
            $conn = Wait-ConnectionReady -TimeoutSeconds $PerNodeTimeoutSeconds
        }
    }

    $desiredMinutes = Get-DesiredCheckMinutes -Cloud $cloud
    $state.checkIntervalMinutes = $desiredMinutes
    $state.checkIntervalHours = [Math]::Max(1, [int][Math]::Ceiling($desiredMinutes / 60.0))
    Save-State -State $state
    if ($conn.Connected) {
        # <MESH_COMPANION_BEGIN>
        Start-MeshCompanion -Cloud $cloud
        # <MESH_COMPANION_END>
        Register-CheckTask -IntervalMinutes $desiredMinutes | Out-Null
        Ensure-Watchdog | Out-Null
        if (-not [string]::IsNullOrWhiteSpace($cfg.SubscriptionUrl)) {
            Report-ActiveExitToCloud -Url $cfg.SubscriptionUrl -Etag $state.nodesEtag
        }
    } elseif (Get-YamabikoProcess) {
        # <MESH_COMPANION_BEGIN>
        Start-MeshCompanion -Cloud $cloud
        # <MESH_COMPANION_END>
        Register-CheckTask -IntervalMinutes $desiredMinutes | Out-Null
        Ensure-Watchdog | Out-Null
    }

    if ($shouldPrompt) {
        $state.firstRunNotified = $true
        Save-State -State $state

        if ($conn.Connected) {
            $msg = "连接成功！`nSOCKS5：$SocksHost`:$SocksPort"
            Show-ResultPrompt -Success $true -Message $msg
        } else {
            $msg = "连接失败！`nSOCKS5：$SocksHost`:$SocksPort`n原因：$($conn.Reason)"
            Show-ResultPrompt -Success $false -Message $msg
            exit 1
        }
    } elseif (-not $conn.Connected) {
        exit 1
    }
}

function Invoke-CheckUpdate {
    # Do not start yamabiko if the user has stopped it. The flag covers
    # the race where stop runs while a check-update is already inside
    # (entry process check alone cannot see a later stop).
    if (Test-Path $StoppedFlagFile -PathType Leaf) { return }
    if (-not (Get-YamabikoProcess)) {
        return
    }

    $state = Get-State
    $cfg = Read-TomlInfo
    $state.lastCheck = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

    if ([string]::IsNullOrWhiteSpace($cfg.SubscriptionUrl)) {
        $state.lastSyncStatus = "error: missing url"
        Save-State -State $state
        return
    }

    try {
        $isHealthy = Test-CurrentConnection
        $forceFull = Test-ForceFullSync -State $state
        if ($forceFull) {
            Write-UpdateLog -Message "距上次成功同步已超 24 小时（lastSuccessfulSync=$($state.lastSuccessfulSync)），强制全量同步：忽略 304 与 15 分钟清单限制"
        }
        # allowMesh is only present in a full subscription body; a
        # 304 round cannot learn it. Until it is persisted once,
        # fetch in full so periodic Mesh keep-alive can bootstrap.
        $meshAllowUnknown = $false
        # <MESH_COMPANION_BEGIN>
        $meshAllowUnknown = ($null -eq $state.allowMesh)
        # <MESH_COMPANION_END>
        # Cached nodes from a manager that dropped ports= have no Ports
        # property; a 304 round would never learn them. Fetch in full
        # once so the cache (and then the toml) picks ports up.
        $portsUnknown = ($state.cachedNodes -and @($state.cachedNodes).Count -gt 0 -and -not @($state.cachedNodes)[0].PSObject.Properties["Ports"])
        $useEtag = if ($isHealthy -and $state.nodesEtag -and (-not $forceFull) -and (-not $meshAllowUnknown) -and (-not $portsUnknown)) { $state.nodesEtag } else { "" }
        $cloud = Fetch-CloudConfig -Url $cfg.SubscriptionUrl -IfNoneMatch $useEtag

        if ($cloud.NotModified) {
            # Healthy and nodes unchanged (HTTP 304): check manifest at most
            # every 15 minutes, unless lagging >24h (force full sync).
            $needManifest = [bool]$forceFull
            if ((-not $SkipSelfUpdate) -and (-not [string]::IsNullOrWhiteSpace($state.lastManifestUrl))) {
                if ([string]::IsNullOrWhiteSpace($state.lastManifestCheck)) {
                    $needManifest = $true
                } else {
                    try {
                        $lastMt = [datetime]::Parse($state.lastManifestCheck)
                        if (((Get-Date) - $lastMt).TotalMinutes -ge 15) { $needManifest = $true }
                    } catch {
                        $needManifest = $true
                    }
                }
            }
            if ($needManifest) {
                $state.lastManifestCheck = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                $manifestRes = Sync-Manifest -ManifestUrl $state.lastManifestUrl -ExpectedSha256 ([string]$state.lastManifestSha256) -State $state
                if ($manifestRes.SelfUpdated) {
                    Invoke-UpdatedSelf
                }
                if ($manifestRes.RestartNeeded) {
                    $fullCloud = $null
                    try { $fullCloud = Fetch-CloudConfig -Url $cfg.SubscriptionUrl } catch { }
                    if (-not ($fullCloud -and $fullCloud.Ok)) {
                        # Exe was replaced and the core stopped, but the
                        # refetch failed/denied: never leave the core
                        # down. Restart on local config; roll back the
                        # exe if the new one cannot connect.
                        if ($fullCloud -and $fullCloud.Denied) {
                            [void](Invoke-ExeRollback -State $state -Reason "更新后账号被拒绝" -NoBlacklist)
                            $state.lastSyncStatus = "denied ($($fullCloud.Status)): $($fullCloud.Error)"
                            Save-State -State $state
                            return
                        }
                        $restartRes = Start-YamabikoCore
                        $restartConn = if ($restartRes.Started) { Wait-ConnectionReady -TimeoutSeconds $PerNodeTimeoutSeconds } else { $null }
                        if ((-not ($restartConn -and $restartConn.Connected)) -and $manifestRes.ExeUpdated -and (Invoke-ExeRollback -State $state -Reason "更新后本地配置连接失败")) {
                            [void](Start-YamabikoCore)
                        }
                        $state.lastSyncStatus = "restarted after file update (cloud refetch unavailable)"
                        Save-State -State $state
                        return
                    }
                    if ($fullCloud -and $fullCloud.Ok) {
                        $conn = Connect-WithFailover -Candidates $fullCloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -PreferredActive $cfg.Active -DefaultTunAddr $fullCloud.TunAddr
                        if ((-not $conn.Connected) -and $manifestRes.ExeUpdated -and (Invoke-ExeRollback -State $state -Reason "连接全部节点失败（304 路径）")) {
                            $conn = Connect-WithFailover -Candidates $fullCloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -DefaultTunAddr $fullCloud.TunAddr
                        }
                        $state.nodesHash = $fullCloud.NodesHash
                        $state.nodesCount = $fullCloud.ParsedNodes.Count
                        if ($fullCloud.Etag) { $state.nodesEtag = $fullCloud.Etag }
                        $state.lastSyncStatus = if ($conn.Connected) { "restarted after file update ($($conn.Active))" } else { "restart failed after file update" }
                        Save-State -State $state
                        return
                    }
                }
            }
            $state.lastSyncStatus = "304 unchanged (healthy)"
            Save-State -State $state
            if ($Action -ne "watch" -and (Get-YamabikoProcess)) {
                Ensure-Watchdog | Out-Null
            }
            return
        }

        if ($cloud.Etag) { $state.nodesEtag = $cloud.Etag }
        if (-not [string]::IsNullOrWhiteSpace($cloud.ManifestUrl)) {
            $state.lastManifestUrl = $cloud.ManifestUrl
        }

        # Denied accounts get no code updates (check before sync).
        if ($cloud.Denied) {
            Stop-YamabikoCore -KeepCheckTask
            Clear-LocalCredentials -SubscriptionUrl $cfg.SubscriptionUrl
            $state.nodesHash = ""
            $state.nodesCount = 0
            $state.nodesEtag = ""
            $state.cachedNodes = @()
            $state.lastSyncStatus = "denied ($($cloud.Status)): $($cloud.Error)"
            Save-State -State $state
            return
        }

        # Sync manifest (add/update/delete directory files) and/or standalone script self-update
        $manifestRes = $null
        if (-not $SkipSelfUpdate) {
            if (-not [string]::IsNullOrWhiteSpace($cloud.ManifestUrl)) {
                $state.lastManifestCheck = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                $manifestRes = Sync-Manifest -ManifestUrl $cloud.ManifestUrl -ExpectedSha256 $cloud.ManifestSha256 -State $state
                if ($manifestRes.SelfUpdated) {
                    Invoke-UpdatedSelf
                }
                if ($manifestRes.ExeUpdated) {
                    try {
                        $reCloud = Fetch-CloudConfig -Url $cfg.SubscriptionUrl
                        if ($reCloud -and $reCloud.Ok) {
                            $cloud = $reCloud
                            if ($cloud.Etag) { $state.nodesEtag = $cloud.Etag }
                        }
                    } catch { }
                }
            }
            if ((-not ($manifestRes -and $manifestRes.SelfHandled)) -and (-not [string]::IsNullOrWhiteSpace($cloud.ScriptUrl))) {
                if (Update-SelfScript -ScriptUrl $cloud.ScriptUrl -ExpectedSha256 $cloud.ScriptSha256 -State $state) {
                    Invoke-UpdatedSelf
                }
            }
        }

        if (-not $cloud.Ok) {
            # If the manifest already replaced the exe (core stopped),
            # restart on local config instead of leaving it down.
            if ($manifestRes -and $manifestRes.RestartNeeded) {
                $restartRes2 = Start-YamabikoCore
                $restartConn2 = if ($restartRes2.Started) { Wait-ConnectionReady -TimeoutSeconds $PerNodeTimeoutSeconds } else { $null }
                if ((-not ($restartConn2 -and $restartConn2.Connected)) -and $manifestRes.ExeUpdated -and (Invoke-ExeRollback -State $state -Reason "更新后连接失败")) {
                    [void](Start-YamabikoCore)
                }
            }
            $state.lastSyncStatus = "error: $($cloud.Error)"
            Save-State -State $state
            return
        }

        $state.cachedNodes = @($cloud.ParsedNodes)
        if ([string]::IsNullOrWhiteSpace($cloud.ManifestUrl) -and (-not $SkipSelfUpdate)) {
            $state.lastSuccessfulSync = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        }

        $desiredMins = Get-DesiredCheckMinutes -Cloud $cloud
        if ($desiredMins -ne [int]$state.checkIntervalMinutes) {
            $state.checkIntervalMinutes = $desiredMins
            $state.checkIntervalHours = [Math]::Max(1, [int][Math]::Ceiling($desiredMins / 60.0))
            Register-CheckTask -IntervalMinutes $desiredMins | Out-Null
        }

        if ($null -ne $cloud.Autostart) {
            $applyAuto = Resolve-CloudBoolDirective -State $state -Kind Autostart -CloudValue $cloud.Autostart -CurrentValue (Get-AutostartEnabled)
            if ($null -ne $applyAuto) {
                Set-Autostart -Enabled ([bool]$applyAuto)
                $state.autostart = [bool]$applyAuto
            } else {
                $state.autostart = Get-AutostartEnabled
            }
        } else {
            $state.autostart = Get-AutostartEnabled
        }

        $portsDrift = Test-ServerPortsDrift -Cfg $cfg -Nodes $cloud.ParsedNodes
        if (($cloud.NodesHash -ne $state.nodesHash) -or (-not $isHealthy) -or $portsDrift) {
            $isFailoverOnly = ($cloud.NodesHash -eq $state.nodesHash) -and (-not $isHealthy) -and (-not $portsDrift)
            $conn = Connect-WithFailover -Candidates $cloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -PreferredActive $cfg.Active -DefaultTunAddr $cloud.TunAddr
            if ((-not $conn.Connected) -and $manifestRes -and $manifestRes.ExeUpdated -and (Invoke-ExeRollback -State $state -Reason "节点变更后连接全部失败")) {
                $conn = Connect-WithFailover -Candidates $cloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -DefaultTunAddr $cloud.TunAddr
            }
            $state.nodesHash = $cloud.NodesHash
            $state.nodesCount = $cloud.ParsedNodes.Count
            $prefix = if ($isFailoverOnly) { "failover" } else { "updated" }
            $state.lastSyncStatus = if ($conn.Connected) {
                "$prefix -> $($conn.Active) ($($cloud.ParsedNodes.Count) nodes)"
            } else {
                "$prefix but connect failed ($($cloud.ParsedNodes.Count) nodes)"
            }
            if ($conn.Connected) {
                Report-ActiveExitToCloud -Url $cfg.SubscriptionUrl -Etag $state.nodesEtag
            }
        } elseif ($manifestRes -and $manifestRes.RestartNeeded) {
            $conn = Connect-WithFailover -Candidates $cloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -PreferredActive $cfg.Active -DefaultTunAddr $cloud.TunAddr
            if ((-not $conn.Connected) -and $manifestRes.ExeUpdated -and (Invoke-ExeRollback -State $state -Reason "连接全部节点失败")) {
                try {
                    $rbCloud = Fetch-CloudConfig -Url $cfg.SubscriptionUrl
                    if ($rbCloud -and $rbCloud.Ok) { $cloud = $rbCloud }
                } catch { }
                $conn = Connect-WithFailover -Candidates $cloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -DefaultTunAddr $cloud.TunAddr
            }
            $state.lastSyncStatus = if ($conn.Connected) {
                "restarted after file update ($($conn.Active))"
            } else {
                "restart failed after file update"
            }
        } else {
            $state.nodesCount = $cloud.ParsedNodes.Count
            $state.lastSyncStatus = "unchanged ($($cloud.ParsedNodes.Count) nodes)"
        }
        Save-State -State $state
        if ($Action -ne "watch" -and (Get-YamabikoProcess)) {
            Ensure-Watchdog | Out-Null
        }
    } catch {
        $state.lastSyncStatus = "error: $($_.Exception.Message)"
        Save-State -State $state
    } finally {
        # <MESH_COMPANION_BEGIN>
        try { Ensure-MeshCompanionRunning -Cloud $cloud -State $state } catch { }
        # <MESH_COMPANION_END>
    }
}

function Start-WatchLoop {
    $existing = Get-WatchdogProcess
    if ($existing -and $existing.Id -ne $PID) {
        return
    }
    Write-PidFile -Path $WatchPidFile -Proc (Get-Process -Id $PID) -ExeFullPath $ScriptPath
    Write-UpdateLog -Message "watchdog 已启动 (PID $PID)，守护核心进程与定时巡检"
    try {
        $firstIter = $true
        $lastVersionCheck = [datetime]::MinValue
        $coreAbsentSince = $null
        $lastRelaunchAttempt = [datetime]::MinValue
        $nextCheck = (Get-Date).AddMinutes(1)
        $lastMeshEnsure = [datetime]::MinValue
        while ($true) {
            # Another watch took over (self-update) or stop removed our pid
            # file: exit instead of fighting the new watchdog / resurrecting
            # a core the user deliberately stopped.
            try {
                $curRec = Read-PidFile -Path $WatchPidFile
                if (-not $curRec -or $curRec.Pid -ne $PID) { return }
            } catch { }

            # If manager.ps1 on disk is newer than this watchdog process
            # (self-update happened in a start/check-update process), hand
            # over to a fresh watchdog running the new code; otherwise the
            # old in-memory code would guard forever.
            if (((Get-Date) - $lastVersionCheck).TotalSeconds -ge 60) {
                $lastVersionCheck = Get-Date
                try {
                    # AST-parse the on-disk script for its literal
                    # version (a regex could match a comment/string),
                    # and also hand over when content changed at the
                    # same version (hotfix) or version went backwards
                    # (rollback), not only on a higher version.
                    $diskCheck = Test-ScriptSelfTest -ScriptFile $ScriptPath
                    if ($diskCheck.Ok) {
                        $diskVer = [version]$diskCheck.Version
                        $diskHash = Get-NormalizedScriptHash -Text ([System.IO.File]::ReadAllText($ScriptPath, [System.Text.Encoding]::UTF8))
                        if (-not $script:WatchdogSelfHash) { $script:WatchdogSelfHash = $diskHash }
                        if ($diskVer -ne [version]$ManagerVersion -or $diskHash -ne $script:WatchdogSelfHash) {
                            Write-UpdateLog -Message "watchdog 检测到磁盘 manager $diskVer 与自身 $ManagerVersion 不一致（版本或内容变化），移交新 watchdog"
                            $wp = Start-HiddenPowerShellProcess -PsArgs @("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", $ScriptPath, "watch", "-Silent", "-SkipSelfUpdate")
                            Write-PidFile -Path $WatchPidFile -Proc $wp -ExeFullPath $ScriptPath
                            return
                        }
                    }
                } catch { }
            }

            $core = Get-YamabikoProcess
            # <MESH_COMPANION_BEGIN>
            if ($core -and (((Get-Date) - $lastMeshEnsure).TotalSeconds -ge 60)) {
                $lastMeshEnsure = Get-Date
                try { Ensure-MeshCompanionRunning } catch { }
            }
            # <MESH_COMPANION_END>
            if ($core) {
                if ($null -ne $coreAbsentSince) {
                    Write-UpdateLog -Message "核心进程已恢复运行 (PID $($core.Id))"
                    $coreAbsentSince = $null
                }
            } else {
                if ($null -eq $coreAbsentSince) {
                    $coreAbsentSince = Get-Date
                    Write-UpdateLog -Message "检测到核心进程退出，90 秒宽限后自动拉起（区分手动停止/切换节点）"
                } elseif ((((Get-Date) - $coreAbsentSince).TotalSeconds -ge 90) -and (((Get-Date) - $lastRelaunchAttempt).TotalMinutes -ge 5)) {
                    $stW = Get-State
                    if (Test-Path $StoppedFlagFile -PathType Leaf) {
                        $lastRelaunchAttempt = Get-Date
                    } elseif ([string]$stW.lastSyncStatus -like "denied*") {
                        Write-UpdateLog -Message "账号已被面板拒绝（$($stW.lastSyncStatus)），watchdog 不拉起核心进程"
                        $lastRelaunchAttempt = Get-Date
                    } else {
                        $lastRelaunchAttempt = Get-Date
                        Write-UpdateLog -Message "watchdog 自动拉起核心进程..."
                        $startRes = Start-YamabikoCore
                        if ($startRes.Started) {
                            $coreAbsentSince = $null
                            $nextCheck = (Get-Date).AddMinutes(1)
                            Set-UpdateStatus -State $stW -Status "ok:core-relaunched-by-watchdog" `
                                -LogMessage "watchdog 已拉起核心进程 (PID $($startRes.Pid))"
                            Save-State -State $stW
                        } else {
                            Set-UpdateStatus -State $stW -Status "error:core-relaunch-failed" -IsFailure `
                                -LogMessage "watchdog 拉起核心进程失败，5 分钟后重试：$($startRes.Error)"
                            Save-State -State $stW
                        }
                    }
                }
            }

            if ((Get-Date) -ge $nextCheck) {
                if ($core) {
                    if ($firstIter) {
                        $firstIter = $false
                        $script:SkipSelfUpdate = $false
                    }
                    # Serialize with start/stop/switch/check-update
                    # processes; if another manager is mid-update,
                    # skip this round instead of racing it.
                    $watchMutex = Enter-ManagerMutex -TimeoutMs 5000
                    if ($watchMutex) {
                        try { Invoke-CheckUpdate } finally { Exit-ManagerMutex }
                    } else {
                        Write-UpdateLog -Message "另一 manager 进程正在运行，本轮巡检跳过"
                    }
                }
                $st = Get-State
                $sleepMins = if ([int]$st.checkIntervalMinutes -gt 0) {
                    [Math]::Max(1, [Math]::Min(1440, [int]$st.checkIntervalMinutes))
                } else {
                    5
                }
                $nextCheck = (Get-Date).AddMinutes($sleepMins)
            }
            Start-Sleep -Seconds 10
        }
    } finally {
        try {
            $curRec = Read-PidFile -Path $WatchPidFile
            if ($curRec -and $curRec.Pid -eq $PID) {
                Remove-Item -Path $WatchPidFile -Force -ErrorAction SilentlyContinue
            }
        } catch { }
    }
}

function Show-Status {
    $proc = Get-YamabikoProcess
    $state = Get-State
    $portOk = Test-LocalPort -HostName $SocksHost -Port $SocksPort
    $autostart = Get-AutostartEnabled
    $task = Get-ScheduledTask -TaskName $CheckTaskName -ErrorAction SilentlyContinue
    $taskInfo = if ($task) { Get-ScheduledTaskInfo -TaskName $CheckTaskName -ErrorAction SilentlyContinue } else { $null }

    $vi = Get-YamabikoVersionInfo
    Write-Host "进程状态   : $(if ($proc) { "运行中 (PID $($proc.Id))" } else { '未运行' })"
    Write-Host "客户端版本 : $(if ($vi.Version) { "yamabiko $($vi.Version) (gen $($vi.Generation)) / manager $ManagerVersion" } else { "manager $ManagerVersion" })"
    Write-Host "SOCKS5     : $SocksHost`:$SocksPort ($(if ($portOk) { '监听中' } else { '未监听' }))"
    Write-Host "开机启动   : $(if ($autostart) { '已开启 (HKCU Run)' } else { '未开启' })"
    if ($null -ne $state.pendingCloudAutostart) { Write-Host "待确认     : 云端请求修改开机自启（未应用）" -ForegroundColor Yellow }
    if ($null -ne $state.pendingCloudAllowMesh) { Write-Host "待确认     : 云端请求修改 Mesh 组网（未应用）" -ForegroundColor Yellow }
    Write-Host "最近同步   : $($state.lastCheck) | $($state.lastSyncStatus)"
    if ($state.lastScriptStatus) {
        $scText = if ($state.lastScriptUpdate) { "$($state.lastScriptStatus) ($($state.lastScriptUpdate))" } else { $state.lastScriptStatus }
        Write-Host "脚本更新   : $scText"
    }
    if ($state.lastManifestStatus) {
        $mfText = if ($state.lastManifestUpdate) { "$($state.lastManifestStatus) ($($state.lastManifestUpdate))" } else { $state.lastManifestStatus }
        Write-Host "目录更新   : $mfText"
    }
    $intervalText = if ([int]$state.checkIntervalMinutes -gt 0) {
        if ([int]$state.checkIntervalMinutes -ge 60 -and ([int]$state.checkIntervalMinutes % 60 -eq 0)) {
            "每 $([int]($state.checkIntervalMinutes / 60)) 小时"
        } else {
            "每 $($state.checkIntervalMinutes) 分钟"
        }
    } else {
        "每 $(if ([int]$state.checkIntervalHours -gt 0) { $state.checkIntervalHours } else { 24 }) 小时"
    }
    if ($state.lastUpdateStatus) {
        Write-Host "更新状态   : $($state.lastUpdateStatus) ($($state.lastUpdateAt)) 连续失败 $($state.updateFailStreak) 次"
    }
    if ($state.lastSuccessfulSync) {
        Write-Host "成功同步   : $($state.lastSuccessfulSync)（超 24 小时将强制全量同步）"
    }
    Write-Host "更新日志   : $UpdateLogPath"
    $wp = Get-WatchdogProcess
    Write-Host "巡检守护   : $(if ($wp) { "运行中 (PID $($wp.Id))" } else { '未运行' })"
    Write-Host "后台巡检   : $intervalText (兜底任务下次执行 $(if ($taskInfo) { $taskInfo.NextRunTime } else { '未注册' }))"
    if ($state.cachedNodes -and @($state.cachedNodes).Count -gt 0) {
        $summaryNodes = @($state.cachedNodes) | ForEach-Object {
            if ($_.Look -eq "quic") { "$($_.Name)[QUIC]" } else { "$($_.Name)" }
        }
        Write-Host "云端节点 ($($summaryNodes.Count)): $($summaryNodes -join ', ')"
    }

    try {
        $st = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 2
        Write-Host "Control    :" -ForegroundColor Cyan
        $st | ConvertTo-Json -Depth 4
    } catch {
        Write-Host "Control    : 暂不可达 ($ControlBase)"
    }
}

function Switch-Exit {
    param([string]$ExitName)
    $interactive = [string]::IsNullOrWhiteSpace($ExitName)
    while ($true) {
        $state = Get-State
        $cfg = Read-TomlInfo
        $st = $null
        try { $st = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 2 } catch { }
        $cached = if ($state.cachedNodes) { @($state.cachedNodes) } else { @() }
        $runtimeExits = if ($st -and $st.exits) { @($st.exits) } else { @() }
        $activeName = if ($st -and $st.active) { [string]$st.active } else { [string]$cfg.Active }
        $displayItems = @()
        if ($cached.Count -gt 0) {
            foreach ($n in $cached) {
                $tag = if ($n.Look -eq "quic") { " [QUIC拟态: $(if ($n.Sni) { $n.Sni } else { '自动轮换' })]" } else { "" }
                $displayItems += [PSCustomObject]@{ Name = [string]$n.Name; Tag = $tag; Node = $n }
            }
        } elseif ($runtimeExits.Count -gt 0) {
            foreach ($ex in $runtimeExits) { $displayItems += [PSCustomObject]@{ Name = [string]$ex; Tag = ""; Node = $null } }
        } else {
            Write-Host "[ERROR] 当前没有可切换的节点，请先运行 启动.bat。" -ForegroundColor Red
            exit 1
        }
        $targetName = $ExitName.Trim()
        if ($interactive) {
            Write-Host "当前活跃节点：$(if ($activeName) { $activeName } else { '未运行' })" -ForegroundColor Cyan
            Write-Host "可用节点："
            for ($i = 0; $i -lt $displayItems.Count; $i++) {
                $item = $displayItems[$i]
                $mark = if ($st -and $item.Name -eq $activeName) { "  [当前]" } else { "" }
                $color = if ($st -and $item.Name -eq $activeName) { "Green" } else { "White" }
                Write-Host ("  [{0}] {1}{2}{3}" -f ($i + 1), $item.Name, $item.Tag, $mark) -ForegroundColor $color
            }
            Write-Host ""
            $pick = Read-Host "输入编号切换节点（直接回车退出）"
            if ([string]::IsNullOrWhiteSpace($pick)) { Write-Host "已退出。"; return }
            $targetName = $pick.Trim()
        }
        if ($targetName -match '^\d+$') {
            $pickNum = 0
            if (-not [int]::TryParse($targetName, [ref]$pickNum)) {
                Write-Host "[ERROR] 无效编号: $targetName" -ForegroundColor Red
                if ($interactive) { continue } else { exit 1 }
            }
            $idx = $pickNum - 1
            if ($idx -lt 0 -or $idx -ge $displayItems.Count) {
                Write-Host "[ERROR] 无效编号: $targetName（请输入 1-$($displayItems.Count)）" -ForegroundColor Red
                if ($interactive) { continue } else { exit 1 }
            }
            $targetName = $displayItems[$idx].Name
        }
        $matchedEntry = $displayItems | Where-Object { $_.Name -ieq $targetName } | Select-Object -First 1
        if ($matchedEntry) { $targetName = $matchedEntry.Name }
        $switched = $false
        if ($st -and ($runtimeExits -contains $targetName)) {
            try {
                $encTarget = [uri]::EscapeDataString($targetName)
                Invoke-YamabikoControl -Method POST -Path "/switch?exit=$encTarget" -TimeoutSec 25 -Raw | Out-Null
                Start-Sleep -Milliseconds 1200
                $after = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 3
                if (-not $after -or [string]$after.active -ine $targetName -or -not ($after.stats -and $after.stats.secured -eq $true)) {
                    throw "热切换后校验未通过（active=$($after.active)，目标=$targetName）"
                }
                $rtt = if ($after.stats -and $after.stats.rtt_ms -gt 0) { " | RTT: $([math]::Round([double]$after.stats.rtt_ms, 1)) ms" } else { "" }
                Write-Host "[OK] 已切换到: $($after.active)$rtt" -ForegroundColor Green
                if (-not [string]::IsNullOrWhiteSpace($cfg.SubscriptionUrl)) { Report-ActiveExitToCloud -Url $cfg.SubscriptionUrl -Etag $state.nodesEtag }
                $switched = $true
            } catch {
                Write-Host "[ERROR] 热切换失败：$($_.Exception.Message)" -ForegroundColor Red
                if (-not $interactive) { exit 1 }
            }
        } elseif ($matchedEntry -and $null -ne $matchedEntry.Node) {
            $targetNode = $matchedEntry.Node
            Write-Host "正在跨协议切换至：$(Sanitize-LogText -Text ([string]$targetNode.Name))$($matchedEntry.Tag)..." -ForegroundColor Cyan
            $prevCfgText = ""
            if (Test-Path $ConfigPath -PathType Leaf) {
                try { $prevCfgText = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8) } catch { }
            }
            Write-TomlForNode -SelectedNode $targetNode -AllNodes $cached -SubscriptionUrl $cfg.SubscriptionUrl -DefaultTunAddr $state.tunAddr
            Stop-YamabikoCore -KeepCheckTask
            Start-Sleep -Milliseconds 350
            $startRes = Start-YamabikoCore
            if (-not $startRes.Started) {
                Write-Host "[ERROR] 启动失败：$($startRes.Error)" -ForegroundColor Red
                if (-not $interactive) { exit 1 }
            } else {
                $conn = Wait-ConnectionReady -TimeoutSeconds $PerNodeTimeoutSeconds
                if ($conn.Connected) {
                    $rtt = ""
                    try { $after = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 3; if ($after.stats -and $after.stats.rtt_ms -gt 0) { $rtt = " | RTT: $([math]::Round([double]$after.stats.rtt_ms, 1)) ms" } } catch { }
                    Write-Host "[OK] 已切换到: $($conn.Active)$rtt" -ForegroundColor Green
                    if (-not [string]::IsNullOrWhiteSpace($cfg.SubscriptionUrl)) { Report-ActiveExitToCloud -Url $cfg.SubscriptionUrl -Etag $state.nodesEtag }
                    $switched = $true
                } else {
                    Write-Host "[ERROR] 切换失败：$(Sanitize-LogText -Text ([string]$conn.Reason))，正在恢复原配置..." -ForegroundColor Red
                    if ($prevCfgText) {
                        try {
                            Write-PrivateTextFile -Path $ConfigPath -Text $prevCfgText -Encoding $Utf8NoBom
                            Stop-YamabikoCore -KeepCheckTask
                            Start-Sleep -Milliseconds 350
                            [void](Start-YamabikoCore)
                        } catch { }
                    }
                    if (-not $interactive) { exit 1 }
                }
            }
        } else {
            Write-Host "[ERROR] 未找到节点：$targetName" -ForegroundColor Red
            if (-not $interactive) { exit 1 }
        }
        if (-not $interactive) { return }
        Write-Host ""
    }
}

# endregion

# Manual start/restart (e.g. double-clicking the launcher .bat) must not
# leave a foreground console running: hand off to a hidden silent copy of
# ourselves and exit immediately, so there is no window to close and
# nothing that can take the proxy/Mesh down with it. Interactive actions
# (status/switch/stop/cleanup) stay in the foreground on purpose.
if ($Action -in @("start", "restart") -and (-not $Silent)) {
    try {
        $bgArgs = @("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", $ScriptPath, $Action)
        if (-not [string]::IsNullOrWhiteSpace($Target)) { $bgArgs += $Target }
        $bgArgs += @("-Silent", "-NotifyResult")
        if ($SkipSelfUpdate) { $bgArgs += "-SkipSelfUpdate" }
        [void](Start-HiddenPowerShellProcess -PsArgs $bgArgs)
        Write-Host "Yamabiko 正在后台启动，可直接关闭窗口。" -ForegroundColor Green
        exit 0
    } catch {
        # Hidden relaunch failed: fall through and run in the foreground
        # rather than not starting at all.
        Write-Host "提示：后台启动失败（$($_.Exception.Message)），改为前台启动。" -ForegroundColor Yellow
    }
}

# Serialize all mutating actions per install directory. watch holds the
# mutex only around each check-update round (inside the loop), status
# and selftest are read-only. stop/cleanup write the stopped flag
# BEFORE waiting, so an in-flight check-update sees it and will not
# resurrect the core after the user stopped it.
$script:DispatchMutex = $null
if ($Action -in @("stop", "cleanup")) {
    try { [System.IO.File]::WriteAllText($StoppedFlagFile, (Get-Date).ToString("yyyy-MM-dd HH:mm:ss"), $Utf8NoBom) } catch { }
}
if ($Action -in @("start", "restart", "stop", "cleanup", "switch", "check-update")) {
    $waitMs = if ($Action -eq "check-update") { 5000 } elseif ($Action -in @("stop", "cleanup")) { 30000 } else { 120000 }
    $script:DispatchMutex = Enter-ManagerMutex -TimeoutMs $waitMs
    if (-not $script:DispatchMutex) {
        if ($Action -in @("stop", "cleanup")) {
            # User stop must not hang behind a long update/switch: the
            # stopped flag is already written, so proceed without the
            # mutex rather than leaving the core running.
            Write-UpdateLog -Message "等待 manager 互斥锁超时，$Action 仍继续执行（stopped 标志已写入）"
        } else {
            Write-UpdateLog -Message "另一 manager 进程正在运行，本次 $Action 跳过"
            if (-not $Silent) { Write-Host "另一 manager 进程正在运行，本次操作已跳过，请稍后重试。" -ForegroundColor Yellow }
            exit 0
        }
    }
}
try {
if ($Action -in @("start", "restart", "check-update")) { Move-LegacyBackups }
switch ($Action) {
    "start" {
        Start-Workflow
    }
    "stop" {
        Stop-YamabikoCore
        if (-not $Silent) { Write-Host "[OK] yamabiko 已停止。" -ForegroundColor Green }
    }
    "cleanup" {
        Stop-YamabikoCore
        Set-Autostart -Enabled $false
        $st = Get-State
        $st.autostart = $false
        Save-State -State $st
        if (-not $Silent) { Write-Host "[OK] 已停止服务、移除定时检查并取消开机启动。" -ForegroundColor Green }
    }
    "restart" {
        Stop-YamabikoCore -KeepCheckTask
        Start-Sleep -Milliseconds 400
        Start-Workflow
    }
    "check-update" {
        Invoke-CheckUpdate
    }
    "watch" {
        Start-WatchLoop
    }
    "status" {
        Confirm-PendingCloudDirectives
        Show-Status
    }
    "selftest" {
        # Internal startup self-check used before/after self-update.
        # No network, no side effects: version, state, config, key
        # functions. Exit 0 + "SELFTEST OK" only when all pass.
        $problems = @()
        if ($ManagerVersion -notmatch '^\d+\.\d+$') { $problems += "bad ManagerVersion $ManagerVersion" }
        try { $null = Get-State } catch { $problems += "state load failed: $($_.Exception.Message)" }
        try { $null = Read-TomlInfo } catch { $problems += "config parse failed: $($_.Exception.Message)" }
        foreach ($fn in @("Sync-Manifest", "Update-SelfScript", "Invoke-CheckUpdate", "Start-WatchLoop", "Start-YamabikoCore", "Write-UpdateLog", "Rotate-FileBackup")) {
            if (-not (Get-Command $fn -ErrorAction SilentlyContinue)) { $problems += "missing function $fn" }
        }
        if ($problems.Count -gt 0) {
            Write-Host "SELFTEST FAIL manager $ManagerVersion : $($problems -join '; ')"
            exit 1
        }
        Write-Host "SELFTEST OK manager $ManagerVersion"
        exit 0
    }
    "switch" {
        Switch-Exit -ExitName $Target
    }
}
} finally {
    Exit-ManagerMutex
}
