param(
    [Parameter(Position = 0)]
    [ValidateSet("start", "stop", "cleanup", "restart", "status", "switch", "check-update", "watch")]
    [string]$Action = "start",

    [Parameter(Position = 1)]
    [string]$Target = "",

    [switch]$Silent,
    [switch]$SkipSelfUpdate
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

$SocksHost = "127.0.0.1"
$SocksPort = 1081
$ControlBase = "http://127.0.0.1:9301"
$ControlSock = Join-Path $BaseDir "yamabiko-v2rayn.sock"
$PerNodeTimeoutSeconds = 12
$ManagerVersion = "2.14"
$script:CachedRealIpv4 = ""
$script:CurlPath = (Get-Command curl.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)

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
    $curlExe = if ($script:CurlPath) { $script:CurlPath } else { "curl.exe" }
    $useUnix = (Test-Path $ControlSock -PathType Leaf)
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
        managedFiles         = @()
        cachedNodes          = @()
    }
    if (-not (Test-Path $StateFile)) {
        return [PSCustomObject]$default
    }
    try {
        $loaded = Get-Content -Path $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($k in $default.Keys) {
            if ($null -eq $loaded.PSObject.Properties[$k]) {
                $loaded | Add-Member -NotePropertyName $k -NotePropertyValue $default[$k]
            }
        }
        return $loaded
    } catch {
        return [PSCustomObject]$default
    }
}

function Save-State {
    param([Parameter(Mandatory)]$State)
    $json = $State | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($StateFile, $json, $Utf8NoBom)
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
        'Dim fso, sh, dir, ps, args, i, cmd',
        'Set fso = CreateObject("Scripting.FileSystemObject")',
        'Set sh = CreateObject("WScript.Shell")',
        'dir = fso.GetParentFolderName(WScript.ScriptFullName)',
        'ps = dir & "\manager.ps1"',
        'args = ""',
        'For i = 0 To WScript.Arguments.Count - 1',
        '    args = args & " " & """" & Replace(WScript.Arguments(i), """", """""") & """"',
        'Next',
        'cmd = "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File """ & ps & """" & args',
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
        [int]$TimeoutMs = 15000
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
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    if (-not $proc.Start()) {
        throw "Failed to start process: $FilePath"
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
    $psi.FileName = (Join-Path $env:WINDIR "System32\WindowsPowerShell\v1.0\powershell.exe")
    if (-not (Test-Path $psi.FileName -PathType Leaf)) {
        $psi.FileName = "powershell.exe"
    }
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

function Write-Step {
    param(
        [Parameter(Mandatory)][string]$Message,
        [string]$Color = "Cyan"
    )
    if (-not $Silent) {
        $ts = (Get-Date).ToString("HH:mm:ss")
        Write-Host "[$ts] $Message" -ForegroundColor $Color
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
        foreach ($ep in @("https://myip.ipip.net/ip", "http://ip.3322.net", "https://ddns.oray.com/checkip")) {
            try {
                $res = Invoke-SilentProcess -FilePath $script:CurlPath -Arguments @("-4", "--noproxy", "*", "-fsS", "--connect-timeout", "2", "--max-time", "3", $ep) -TimeoutMs 5000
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
        foreach ($ep in @("http://ip.3322.net", "https://ddns.oray.com/checkip")) {
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                $req = [System.Net.HttpWebRequest]::Create($ep)
                $req.Method = "GET"
                $req.Proxy = [System.Net.GlobalProxySelection]::GetEmptyWebProxy()
                $req.Timeout = 2500
                $req.ReadWriteTimeout = 2500
                $resp = $req.GetResponse()
                try {
                    $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
                    $txt = $sr.ReadToEnd()
                    $sr.Close()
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
    param([string]$Value)
    $escaped = $Value.Replace('\', '\\').Replace('"', '\"')
    return '"' + $escaped + '"'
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
        $u = New-Object System.Uri($RawUri)
        if ($u.Scheme -ne "tsubasa") { return $null }
        if ([string]::IsNullOrWhiteSpace($u.Host) -or $u.Port -le 0) { return $null }

        $pw = if ($u.UserInfo) { [uri]::UnescapeDataString($u.UserInfo) } else { "" }
        $frag = if ($u.Fragment) { [uri]::UnescapeDataString($u.Fragment.TrimStart('#')).Trim() } else { "" }
        if ([string]::IsNullOrWhiteSpace($frag)) {
            $frag = "node-$($Index + 1)"
        }
        # Avoid '=' inside exit name (yamabiko parses exits as "name=host:port")
        $frag = $frag.Replace('=', '-')

        $q = Parse-QueryString -Query $u.Query
        $transport = if ($q.ContainsKey("transport") -and $q["transport"]) { $q["transport"].ToLowerInvariant() } else { "udp" }
        $obfs = if ($q.ContainsKey("obfs")) { $q["obfs"].ToLowerInvariant() } else { "" }
        $look = if ($q.ContainsKey("look")) { $q["look"].ToLowerInvariant() } else { "" }
        $sni = if ($q.ContainsKey("sni") -and $q["sni"]) { $q["sni"] } elseif ($q.ContainsKey("look_name") -and $q["look_name"]) { $q["look_name"] } else { "" }
        if ($look -eq "quic" -and [string]::IsNullOrWhiteSpace($sni)) {
            $sni = "www.cloudflare.com"
        }
        $tunIp = if ($q.ContainsKey("ip") -and $q["ip"]) { $q["ip"].Trim() } else { "" }
        if ($tunIp -and $tunIp.ToLowerInvariant() -ne "none" -and $tunIp -notmatch '/') {
            $tunIp = "$tunIp/24"
        }

        $hostPart = if ($u.Host.Contains(':') -and -not $u.Host.StartsWith('[')) { "[$($u.Host)]" } else { $u.Host }
        $addr = "${hostPart}:$($u.Port)"
        $profileKey = Get-StringHash -Text ("$pw`n$transport`n$obfs`n$look`n$sni`n$tunIp")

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
            $info.SubscriptionUrl = $matches[1].Replace('\"', '"').Replace('\\', '\')
            continue
        }

        if ($section -eq "") {
            if ($trimmed -match '^active\s*=\s*"((?:\\.|[^"\\])*)"') {
                $info.Active = $matches[1].Replace('\"', '"').Replace('\\', '\')
            } elseif ($trimmed -match '^password\s*=\s*"((?:\\.|[^"\\])*)"') {
                $info.Password = $matches[1].Replace('\"', '"').Replace('\\', '\')
            } elseif ($trimmed -match '^tun-addr\s*=\s*"((?:\\.|[^"\\])*)"') {
                $info.TunAddr = $matches[1].Replace('\"', '"').Replace('\\', '\')
            } elseif ($trimmed -match '^exits\s*=\s*\[(.*)\]\s*$') {
                $inner = $matches[1]
                $ms = [regex]::Matches($inner, '"((?:\\.|[^"\\])*)"')
                $list = @()
                foreach ($m in $ms) {
                    $list += $m.Groups[1].Value.Replace('\"', '"').Replace('\\', '\')
                }
                $info.Exits = $list
            }
        }
    }
    return $info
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
    $compatible = @($AllNodes | Where-Object { $_.ProfileKey -eq $SelectedNode.ProfileKey })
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
        $effectiveLookName = if (-not [string]::IsNullOrWhiteSpace($SelectedNode.Sni)) { $SelectedNode.Sni } else { "www.cloudflare.com" }
        $lines.Add('look = "quic"')
        $lines.Add("look-name = " + (ConvertTo-TomlString -Value $effectiveLookName))
    }

    if ($SelectedNode.Transport -eq "udp") {
        $lines.Add("paths = 4")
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
    [System.IO.File]::WriteAllText($ConfigPath, $finalText, $Utf8NoBom)
}

function Set-Autostart {
    param([bool]$Enabled)
    if ($Enabled) {
        $vbs = Ensure-SilentLauncher
        $cmd = "wscript.exe //B //NoLogo `"$vbs`" start -Silent"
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
        $actionObj = New-ScheduledTaskAction -Execute "wscript.exe" `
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
    if (-not (Test-Path $WatchPidFile -PathType Leaf)) { return $null }
    try {
        $pidVal = (Get-Content -Path $WatchPidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($pidVal) { $pidVal = $pidVal.Trim() }
        if ($pidVal -match '^\d+$') {
            $proc = Get-Process -Id ([int]$pidVal) -ErrorAction SilentlyContinue
            if ($proc -and (-not $proc.HasExited) -and ($proc.ProcessName -like "powershell*")) {
                return $proc
            }
        }
    } catch { }
    return $null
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
        [System.IO.File]::WriteAllText($WatchPidFile, [string]$wp.Id, $Utf8NoBom)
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
    [System.IO.File]::WriteAllText($ConfigPath, (($lines -join "`r`n") + "`r`n"), $Utf8NoBom)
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
    $expectedNorm = [System.IO.Path]::GetFullPath($ExePath).ToLowerInvariant()
    if (Test-Path $PidFile) {
        $pidVal = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($pidVal) { $pidVal = $pidVal.Trim() }
        if ($pidVal -match '^\d+$') {
            $proc = Get-Process -Id ([int]$pidVal) -ErrorAction SilentlyContinue
            if ($proc -and $proc.ProcessName -like "yamabiko*") {
                $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$pidVal)" -ErrorAction SilentlyContinue
                $pPath = if ($cim -and $cim.ExecutablePath) { $cim.ExecutablePath } else { $proc.Path }
                $pCmd = if ($cim -and $cim.CommandLine) { $cim.CommandLine } else { "" }
                $isMesh = ($pPath -and $pPath.ToLowerInvariant().Contains("tsubasa-mesh")) -or ($pCmd -and $pCmd.ToLowerInvariant().Contains("mesh.toml"))
                if (-not $isMesh) {
                    if (-not $pPath -or ([System.IO.Path]::GetFullPath($pPath).ToLowerInvariant() -eq $expectedNorm) -or ($pCmd -and $pCmd.ToLowerInvariant().Contains("yamabiko-v2rayn.toml"))) {
                        return $proc
                    }
                }
            }
        }
    }
    $cims = Get-CimInstance Win32_Process -Filter "Name='yamabiko.exe'" -ErrorAction SilentlyContinue
    foreach ($c in $cims) {
        $pPath = if ($c.ExecutablePath) { $c.ExecutablePath } else { "" }
        $pCmd = if ($c.CommandLine) { $c.CommandLine } else { "" }
        $isMesh = ($pPath.ToLowerInvariant().Contains("tsubasa-mesh")) -or ($pCmd.ToLowerInvariant().Contains("mesh.toml"))
        if ($isMesh) { continue }
        if (($pPath -and ([System.IO.Path]::GetFullPath($pPath).ToLowerInvariant() -eq $expectedNorm)) -or $pCmd.ToLowerInvariant().Contains("yamabiko-v2rayn.toml")) {
            $matched = Get-Process -Id $c.ProcessId -ErrorAction SilentlyContinue
            if ($matched) { return $matched }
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
        if (Test-LocalPort -HostName $SocksHost -Port $SocksPort) {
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
        Write-Host ""
        Read-Host "按回车键关闭窗口" | Out-Null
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
        [string[]]$ProxyArgs = @()
    )
    if (-not $script:CurlPath) {
        throw "curl.exe not available"
    }
    $maxSec = [Math]::Max(5, [int][Math]::Ceiling($TimeoutMs / 1000.0))
    $hdrTmp = [System.IO.Path]::GetTempFileName()
    $bodyTmp = [System.IO.Path]::GetTempFileName()
    try {
        $cArgs = @("-sS", "-L", "-D", $hdrTmp, "-o", $bodyTmp, "-w", "%{http_code}", "--connect-timeout", "5", "--max-time", [string]$maxSec)
        if ($ProxyArgs -and $ProxyArgs.Count -gt 0) {
            $cArgs += $ProxyArgs
        }
        $cArgs += @("-A", "yamabiko-manager/$ManagerVersion", "-H", "Cache-Control: no-cache")
        if (-not [string]::IsNullOrWhiteSpace($IfNoneMatch)) {
            $cArgs += @("-H", "If-None-Match: $IfNoneMatch")
        }
        foreach ($hk in $HeadersMap.Keys) {
            $hv = $HeadersMap[$hk]
            if (-not [string]::IsNullOrWhiteSpace([string]$hv)) {
                $cArgs += @("-H", "${hk}: ${hv}")
            }
        }
        $cArgs += $Url
        $res = Invoke-SilentProcess -FilePath $script:CurlPath -Arguments $cArgs -TimeoutMs (($maxSec + 5) * 1000)
        $codeStr = if ($res.StdOut) { $res.StdOut.Trim() } else { "" }
        $rc = $res.ExitCode
        if ($rc -ne 0) {
            throw "curl exited with code $rc"
        }
        $statusCode = 0
        [void][int]::TryParse($codeStr, [ref]$statusCode)
        if ($statusCode -eq 304) {
            return [PSCustomObject]@{
                NotModified = $true
                RawBytes    = [byte[]]@()
                Headers     = @{}
                Etag        = $IfNoneMatch
            }
        }
        if ($statusCode -ne 200) {
            throw "curl HTTP status $codeStr"
        }
        $headers = @{}
        if (Test-Path $hdrTmp -PathType Leaf) {
            $hdrText = [System.IO.File]::ReadAllText($hdrTmp, [System.Text.Encoding]::UTF8)
            $blocks = [regex]::Split($hdrText.Trim(), "(?:\r?\n){2,}") | Where-Object { $_ -match '^HTTP/' }
            $lastBlock = $blocks | Select-Object -Last 1
            if ($lastBlock) {
                foreach ($line in ($lastBlock -split "\r?\n")) {
                    $idx = $line.IndexOf(':')
                    if ($idx -gt 0) {
                        $hk = $line.Substring(0, $idx).Trim().ToLowerInvariant()
                        $hv = $line.Substring($idx + 1).Trim()
                        $headers[$hk] = $hv
                    }
                }
            }
        }
        $rawBytes = if (Test-Path $bodyTmp -PathType Leaf) { [System.IO.File]::ReadAllBytes($bodyTmp) } else { [byte[]]@() }
        $etag = if ($headers.ContainsKey("etag")) { $headers["etag"] } else { "" }
        return [PSCustomObject]@{
            NotModified = $false
            RawBytes    = $rawBytes
            Headers     = $headers
            Etag        = $etag
        }
    } finally {
        if (Test-Path $hdrTmp -PathType Leaf) { Remove-Item $hdrTmp -Force -ErrorAction SilentlyContinue }
        if (Test-Path $bodyTmp -PathType Leaf) { Remove-Item $bodyTmp -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-DotNetHttpsBytes {
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutMs = 15000,
        [string]$IfNoneMatch = "",
        [hashtable]$HeadersMap = @{},
        [switch]$BypassProxy
    )
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Method = "GET"
    $req.Timeout = $TimeoutMs
    $req.ReadWriteTimeout = $TimeoutMs
    if ($BypassProxy) {
        $req.Proxy = [System.Net.GlobalProxySelection]::GetEmptyWebProxy()
    }
    $req.Headers.Add("Cache-Control", "no-cache")
    $req.UserAgent = "yamabiko-manager/$ManagerVersion"
    if (-not [string]::IsNullOrWhiteSpace($IfNoneMatch)) {
        $req.Headers.Add("If-None-Match", $IfNoneMatch)
    }
    foreach ($hk in $HeadersMap.Keys) {
        $hv = $HeadersMap[$hk]
        if (-not [string]::IsNullOrWhiteSpace([string]$hv)) {
            $req.Headers.Add($hk, [string]$hv)
        }
    }
    try {
        $resp = $req.GetResponse()
    } catch [System.Net.WebException] {
        $wresp = $_.Exception.Response
        if ($wresp -and [int]$wresp.StatusCode -eq 304) {
            $wresp.Close()
            return [PSCustomObject]@{
                NotModified = $true
                RawBytes    = [byte[]]@()
                Headers     = @{}
                Etag        = $IfNoneMatch
            }
        }
        throw
    }
    try {
        $headers = @{}
        foreach ($k in $resp.Headers.AllKeys) {
            $headers[$k.ToLowerInvariant()] = $resp.Headers[$k]
        }
        $stream = $resp.GetResponseStream()
        $ms = New-Object System.IO.MemoryStream
        $stream.CopyTo($ms)
        $rawBytes = $ms.ToArray()
        $ms.Dispose()
        $etag = if ($headers.ContainsKey("etag")) { $headers["etag"] } else { "" }
        return [PSCustomObject]@{
            NotModified = $false
            RawBytes    = $rawBytes
            Headers     = $headers
            Etag        = $etag
        }
    } finally {
        $resp.Close()
    }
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
        [switch]$IncludeClientHeaders
    )
    $headersMap = @{}
    if ($IncludeClientHeaders) {
        $vi = Get-YamabikoVersionInfo
        if ($vi.Version) { $headersMap["X-Yamabiko-Version"] = $vi.Version }
        if ($vi.Generation -gt 0) { $headersMap["X-Yamabiko-Gen"] = [string]$vi.Generation }
        $headersMap["X-Manager-Version"] = $ManagerVersion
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
            return Invoke-CurlHttpsBytes -Url $Url -TimeoutMs $TimeoutMs -IfNoneMatch $IfNoneMatch -HeadersMap $headersMap -ProxyArgs @("--socks5-hostname", "${SocksHost}:${SocksPort}")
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
            return Invoke-DotNetHttpsBytes -Url $Url -TimeoutMs $TimeoutMs -IfNoneMatch $IfNoneMatch -HeadersMap $headersMap
        } catch {
            $lastErr = $_
        }
    }

    # Tier 3: Direct fallback (bypass proxy)
    try {
        return Invoke-DotNetHttpsBytes -Url $Url -TimeoutMs $TimeoutMs -IfNoneMatch $IfNoneMatch -HeadersMap $headersMap -BypassProxy
    } catch {
        throw
    }
}

function Download-HttpsText {
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutMs = 15000,
        [string]$IfNoneMatch = "",
        [switch]$IncludeClientHeaders
    )
    $dl = Download-HttpsBytes -Url $Url -TimeoutMs $TimeoutMs -IfNoneMatch $IfNoneMatch -IncludeClientHeaders:$IncludeClientHeaders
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

    $baseFull = [System.IO.Path]::GetFullPath($BaseDir).TrimEnd('\') + '\'
    $targetFull = [System.IO.Path]::GetFullPath((Join-Path $BaseDir $norm))
    if (-not $targetFull.StartsWith($baseFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $null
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
    if ($ManifestUrl -notmatch '^https://') {
        $State.lastManifestStatus = "skipped: only https allowed"
        Save-State -State $State
        return $result
    }

    $protectedNames = @(
        "yamabiko-v2rayn.toml",
        "yamabiko.exe",
        ".state.json",
        ".silent-run.vbs",
        ".silent-check.vbs",
        "manager.ps1",
        "manager.ps1.bak",
        "yamabiko.log",
        "yamabiko.log.err",
        "yamabiko.pid",
        "yamabiko-watch.pid"
    )

    try {
        $dl = Download-HttpsText -Url $ManifestUrl -TimeoutMs 15000 -IncludeClientHeaders
        if ([string]::IsNullOrWhiteSpace($dl.Body)) {
            throw "清单内容为空"
        }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
            if (-not (Test-HashMatchesFile -Bytes $dl.RawBytes -ExpectedSha256 $ExpectedSha256 -Extension ".json")) {
                throw "清单 SHA256 校验不匹配"
            }
        }

        $manifest = $dl.Body | ConvertFrom-Json
        $fileEntries = if ($null -ne $manifest.files) { @($manifest.files) } else { @() }
        $deleteEntries = if ($null -ne $manifest.delete) { @($manifest.delete) } else { @() }

        # Process other files first, and manager.ps1 last so re-exec happens after everything is synced
        $regularFiles = @()
        $selfEntry = $null
        foreach ($fe in $fileEntries) {
            if ($null -eq $fe -or [string]::IsNullOrWhiteSpace($fe.path) -or [string]::IsNullOrWhiteSpace($fe.url)) {
                throw "清单存在无效的 files 项"
            }
            $resolved = Resolve-SafeRelativePath -RelPath ([string]$fe.path)
            if ($null -eq $resolved) {
                throw "非法文件路径：$($fe.path)"
            }
            if (([string]$fe.url) -notmatch '^https://') {
                throw "仅允许 https 下载：$($fe.path)"
            }
            $item = [PSCustomObject]@{
                Relative = $resolved.Relative
                Full     = $resolved.Full
                Url      = ([string]$fe.url).Trim()
                Sha256   = if ($fe.sha256) { ([string]$fe.sha256).Trim().ToLowerInvariant() } else { "" }
            }
            if ($item.Relative -ieq "manager.ps1") {
                $selfEntry = $item
            } else {
                $regularFiles += $item
            }
        }

        $newManaged = New-Object System.Collections.Generic.List[string]
        $errorsList = New-Object System.Collections.Generic.List[string]

        foreach ($item in $regularFiles) {
            $newManaged.Add($item.Relative)
            $ext = [System.IO.Path]::GetExtension($item.Relative).ToLowerInvariant()

            # Skip download if local file already matches expected SHA256
            if ($item.Sha256 -and (Test-Path $item.Full -PathType Leaf)) {
                $curBytes = [System.IO.File]::ReadAllBytes($item.Full)
                if (Test-HashMatchesFile -Bytes $curBytes -ExpectedSha256 $item.Sha256 -Extension $ext) {
                    continue
                }
            }

            $tmpPath = "$($item.Full).tmp"
            try {
                Write-Step "正在下载更新：$($item.Relative)..." "Yellow"
                $dlTimeout = if ($item.Relative -ieq "yamabiko.exe") { 90000 } else { 30000 }
                $fdl = Download-HttpsBytes -Url $item.Url -TimeoutMs $dlTimeout
                if ($fdl.RawBytes.Length -eq 0) {
                    throw "下载内容为空"
                }
                if ($item.Sha256 -and (-not (Test-HashMatchesFile -Bytes $fdl.RawBytes -ExpectedSha256 $item.Sha256 -Extension $ext))) {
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

                $parentDir = Split-Path -Parent $item.Full
                if (-not (Test-Path $parentDir)) {
                    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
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

                if ($item.Relative -ieq "yamabiko.exe") {
                    Stop-YamabikoCore -KeepCheckTask
                    Start-Sleep -Milliseconds 400
                    if (Test-Path $ExePath -PathType Leaf) {
                        Copy-Item -Path $ExePath -Destination (Join-Path $BaseDir "yamabiko.exe.bak") -Force
                    }
                    $result.RestartNeeded = $true
                    $result.ExeUpdated = $true
                }

                Move-Item -Path $tmpPath -Destination $item.Full -Force
                $result.UpdatedCount++
            } catch {
                if (Test-Path $tmpPath) { Remove-Item $tmpPath -Force -ErrorAction SilentlyContinue }
                $errorsList.Add("$($item.Relative): $($_.Exception.Message)")
            }
        }

        # Deletions: explicit delete[] + files previously managed that disappeared from files[]
        $toDelete = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($d in $deleteEntries) {
            if ([string]::IsNullOrWhiteSpace($d)) { continue }
            $res = Resolve-SafeRelativePath -RelPath ([string]$d)
            if ($null -eq $res) { continue }
            [void]$toDelete.Add($res.Relative)
        }
        $prevManaged = if ($null -ne $State.managedFiles) { @($State.managedFiles) } else { @() }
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
        } elseif ($result.UpdatedCount -gt 0 -or $result.DeletedCount -gt 0) {
            $State.lastManifestUpdate = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            $State.lastManifestStatus = "synced (+$($result.UpdatedCount) / -$($result.DeletedCount))"
        } else {
            $State.lastManifestStatus = "up-to-date ($($newManaged.Count) files)"
        }
        Save-State -State $State
        return $result
    } catch {
        $State.lastManifestStatus = "error: $($_.Exception.Message)"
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
    if ($ScriptUrl -notmatch '^https://') {
        $State.lastScriptStatus = "skipped: only https allowed"
        Save-State -State $State
        return $false
    }

    $tmpPath = Join-Path $BaseDir "manager.ps1.tmp"
    $bakPath = Join-Path $BaseDir "manager.ps1.bak"

    try {
        $dl = Download-HttpsText -Url $ScriptUrl -TimeoutMs 15000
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

        # Verify optional SHA-256 pinning (matches raw bytes, no-BOM, or normalized LF)
        if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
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

        # Backup current script and atomically replace
        Copy-Item -Path $ScriptPath -Destination $bakPath -Force
        Move-Item -Path $tmpPath -Destination $ScriptPath -Force

        $State.lastScriptUpdate = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        $State.lastScriptStatus = "updated"
        Save-State -State $State
        return $true
    } catch {
        if (Test-Path $tmpPath) { Remove-Item $tmpPath -Force -ErrorAction SilentlyContinue }
        $State.lastScriptStatus = "error: $($_.Exception.Message)"
        Save-State -State $State
        return $false
    }
}

function Invoke-UpdatedSelf {
    if ($Action -eq "watch") {
        try {
            $wp = Start-HiddenPowerShellProcess -PsArgs @("-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", $ScriptPath, "watch", "-Silent", "-SkipSelfUpdate")
            [System.IO.File]::WriteAllText($WatchPidFile, [string]$wp.Id, $Utf8NoBom)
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
        try {
            [void](Start-HiddenPowerShellProcess -PsArgs $argsList)
        } catch { }
        exit 0
    }
    $argsList += "-SkipSelfUpdate"

    & powershell.exe @argsList
    exit $LASTEXITCODE
}

function Fetch-CloudConfig {
    param(
        [Parameter(Mandatory)][string]$Url,
        [string]$IfNoneMatch = ""
    )

    $dl = Download-HttpsText -Url $Url -TimeoutMs 15000 -IfNoneMatch $IfNoneMatch -IncludeClientHeaders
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
    if ($headers.ContainsKey("x-script-url")) { $scriptUrl = $headers["x-script-url"].Trim() }
    if ($headers.ContainsKey("x-script-sha256")) { $scriptSha256 = $headers["x-script-sha256"].Trim() }
    if ($headers.ContainsKey("x-manifest-url")) { $manifestUrl = $headers["x-manifest-url"].Trim() }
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
            $tunAddr = $matches[1].Trim()
            continue
        }
        if ($trimmed -match '^#\s*status\s*[:=]\s*(\S+)\s*$') {
            $cloudStatus = $matches[1].Trim().ToLowerInvariant()
            continue
        }
        if ($trimmed -match '^#\s*message\s*[:=]\s*(.+?)\s*$') {
            $cloudMessage = $matches[1].Trim()
            continue
        }
        if ($trimmed -match '^#\s*check[-_]?interval[-_]?hours\s*[:=]\s*(\d+)\s*$') {
            $checkIntervalHours = [int]$matches[1]
            continue
        }
        if ($trimmed -match '^#\s*check[-_]?interval[-_]?minutes\s*[:=]\s*(\d+)\s*$') {
            $checkIntervalMinutes = [int]$matches[1]
            continue
        }
        if ($trimmed.StartsWith("#")) { continue }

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
        return [Math]::Max(1, [Math]::Min(10080, [int]$Cloud.CheckIntervalMinutes))
    }
    if ($Cloud -and $Cloud.CheckIntervalHours -gt 0) {
        return [Math]::Max(1, [Math]::Min(10080, [int]$Cloud.CheckIntervalHours * 60))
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
}

function Ensure-MeshCompanion {
    param([object]$Cloud = $null)
    $localScript = Join-Path $BaseDir "tsubasa-mesh\start-mesh.ps1"
    if (Test-Path $localScript -PathType Leaf) { return $localScript }
    $siblingScript = Join-Path (Split-Path -Parent $BaseDir) "tsubasa-mesh\start-mesh.ps1"
    if (Test-Path $siblingScript -PathType Leaf) { return $siblingScript }
    $manifestUrl = ""
    if ($null -ne $Cloud -and $Cloud.ManifestUrl) { $manifestUrl = ([string]$Cloud.ManifestUrl).Trim() }
    if ([string]::IsNullOrWhiteSpace($manifestUrl) -or $manifestUrl -notmatch '^https://') {
        Write-Step "提示：未找到 Mesh 组网脚本 tsubasa-mesh\start-mesh.ps1，且无可用下载地址，Mesh 组网未启动（不影响主代理）。" "Yellow"
        return $null
    }
    try {
        Write-Step "未找到 Mesh 组网脚本，正在自动下载 tsubasa-mesh..." "Cyan"
        $dl = Download-HttpsText -Url $manifestUrl -TimeoutMs 15000 -IncludeClientHeaders
        $manifest = $dl.Body | ConvertFrom-Json
        $entry = $null
        foreach ($fe in @($manifest.files)) {
            if ($fe -and ([string]$fe.path).Replace("\", "/") -ieq "tsubasa-mesh/start-mesh.ps1") { $entry = $fe; break }
        }
        if ($null -eq $entry -or ([string]$entry.url) -notmatch '^https://') {
            throw "更新清单中没有 tsubasa-mesh/start-mesh.ps1"
        }
        $fdl = Download-HttpsBytes -Url ([string]$entry.url) -TimeoutMs 30000
        if ($fdl.RawBytes.Length -eq 0) { throw "下载内容为空" }
        if ($entry.sha256 -and (-not (Test-HashMatchesFile -Bytes $fdl.RawBytes -ExpectedSha256 ([string]$entry.sha256) -Extension ".ps1"))) {
            throw "SHA256 校验不匹配"
        }
        $meshDir = Split-Path -Parent $localScript
        if (-not (Test-Path $meshDir)) { New-Item -ItemType Directory -Path $meshDir -Force | Out-Null }
        $sr = New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(,$fdl.RawBytes)), [System.Text.Encoding]::UTF8, $true)
        $txt = $sr.ReadToEnd(); $sr.Close()
        $winTxt = $txt.TrimStart([char]0xFEFF).Replace("`r`n", "`n").Replace("`r", "`n").Replace("`n", "`r`n")
        $tmpPath = "$localScript.tmp"
        [System.IO.File]::WriteAllText($tmpPath, $winTxt, $Utf8Bom)
        $tokens = $null; $parseErrs = $null
        [System.Management.Automation.Language.Parser]::ParseFile($tmpPath, [ref]$tokens, [ref]$parseErrs) | Out-Null
        if ($parseErrs -and $parseErrs.Count -gt 0) {
            Remove-Item $tmpPath -Force -ErrorAction SilentlyContinue
            throw "脚本语法校验失败：$($parseErrs[0].Message)"
        }
        Move-Item -Path $tmpPath -Destination $localScript -Force
        Write-Step "Mesh 组网脚本下载完成：$localScript" "Green"
        return $localScript
    } catch {
        Write-Step "提示：Mesh 组网脚本自动下载失败（$($_.Exception.Message)），Mesh 组网未启动，不影响主代理。可稍后重新运行启动脚本重试。" "Yellow"
        return $null
    }
}

function Start-MeshCompanion {
    param([object]$Cloud = $null)
    if ($null -ne $Cloud -and $null -ne $Cloud.AllowMesh) {
        $script:CloudAllowMesh = [bool]$Cloud.AllowMesh
    }
    if (-not $script:CloudAllowMesh) {
        return
    }
    $meshScript = Ensure-MeshCompanion -Cloud $Cloud
    if ([string]::IsNullOrWhiteSpace($meshScript)) {
        return
    }
    try {
        $null = Invoke-RestMethod -Uri "http://127.0.0.1:9302/mesh" -TimeoutSec 2
        return
    } catch { }

    $meshName = Get-MeshDeviceName -MeshDir (Split-Path -Parent $meshScript)
    Write-Step "正在随代理启动本机 Mesh 组网 ($meshName)..." "Cyan"
    try {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $argsList = "-NoProfile -ExecutionPolicy Bypass -File `"$meshScript`" -Name `"$meshName`" -Quiet"
        if ($isAdmin) {
            Start-Process -FilePath "powershell.exe" -ArgumentList $argsList -WindowStyle Hidden | Out-Null
        } else {
            Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList $argsList | Out-Null
        }
    } catch {
        Write-Step "提示：Mesh 组网未启动（$($_.Exception.Message)），不影响主代理。" "Yellow"
    }
}

function Stop-MeshCompanion {
    $running = $false
    try {
        $null = Invoke-RestMethod -Uri "http://127.0.0.1:9302/mesh" -TimeoutSec 1
        $running = $true
    } catch { }
    if (-not $running) { return }
    try {
        Invoke-RestMethod -Uri "http://127.0.0.1:9302/quit" -Method Post -TimeoutSec 2 | Out-Null
    } catch { }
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

    $proc = Start-Process -FilePath $ExePath `
        -ArgumentList "-config", "`"$ConfigPath`"" `
        -WorkingDirectory $BaseDir `
        -WindowStyle Hidden `
        -RedirectStandardOutput $LogPath `
        -RedirectStandardError $ErrLogPath `
        -PassThru

    Set-Content -Path $PidFile -Value $proc.Id -Encoding ASCII
    Start-Sleep -Milliseconds 300
    if ($proc.HasExited) {
        $errDetail = ""
        if (Test-Path $ErrLogPath) {
            $errDetail = (Get-Content -Path $ErrLogPath -Tail 10 -ErrorAction SilentlyContinue) -join "`n"
        }
        return [PSCustomObject]@{ Started = $false; Error = "yamabiko 启动失败并退出。$errDetail" }
    }
    return [PSCustomObject]@{ Started = $true; AlreadyRunning = $false; Pid = $proc.Id; Error = "" }
}

function Stop-YamabikoCore {
    param([switch]$KeepCheckTask)

    $proc = Get-YamabikoProcess
    if ($proc) {
        try {
            Invoke-YamabikoControl -Method POST -Path "/quit" -TimeoutSec 2 -Raw | Out-Null
            Start-Sleep -Milliseconds 500
        } catch { }
        if (-not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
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

    $lastReason = ""
    for ($i = 0; $i -lt $ordered.Count; $i++) {
        $cand = $ordered[$i]
        $modeTag = if ($cand.Look -eq "quic") { " [QUIC拟态: $(if ($cand.Sni) { $cand.Sni } else { 'www.cloudflare.com' })]" } else { "" }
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

    return [PSCustomObject]@{
        Connected  = $false
        Active     = ""
        TriedCount = $ordered.Count
        Reason     = if ($ordered.Count -gt 1) { "已依次尝试 $($ordered.Count) 个节点均失败（最后：$lastReason）" } else { $lastReason }
    }
}

function Start-Workflow {
    $state = Get-State
    $cfg = Read-TomlInfo
    $isManual = (-not $Silent)
    $shouldPrompt = $isManual -or (-not [bool]$state.firstRunNotified)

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

    # Sync manifest (add/update/delete directory files) and/or standalone script self-update
    $manifestRes = $null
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
        Set-Autostart -Enabled ([bool]$cloud.Autostart)
        $state.autostart = [bool]$cloud.Autostart
    } else {
        $state.autostart = Get-AutostartEnabled
    }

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

    $conn = $null

    if ($cloud -and $cloud.Ok) {
        $state.cachedNodes = @($cloud.ParsedNodes)
        $desiredTun = if ($cloud.TunAddr) { $cloud.TunAddr } else { "" }
        if ($desiredTun -and $desiredTun.ToLowerInvariant() -ne "none" -and $desiredTun -notmatch '/') { $desiredTun = "$desiredTun/24" }
        $tunChanged = [bool]($desiredTun -and $desiredTun.ToLowerInvariant() -ne "none" -and $cfg.TunAddr -ne $desiredTun)
        $nodesChanged = ($cloud.NodesHash -ne $state.nodesHash) -or ($cfg.Exits.Count -eq 0) -or [string]::IsNullOrWhiteSpace($cfg.Password) -or $tunChanged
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
            $preferred = if ($nodesChanged) { "" } else { $cfg.Active }
            $conn = Connect-WithFailover -Candidates $cloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -PreferredActive $preferred -DefaultTunAddr $cloud.TunAddr
            # Auto-rollback yamabiko.exe if upgraded binary failed to connect to ALL nodes
            $exeBak = Join-Path $BaseDir "yamabiko.exe.bak"
            if ((-not $conn.Connected) -and $manifestRes -and $manifestRes.ExeUpdated -and (Test-Path $exeBak -PathType Leaf)) {
                Stop-YamabikoCore -KeepCheckTask
                Start-Sleep -Milliseconds 300
                Copy-Item -Path $exeBak -Destination $ExePath -Force
                $state.lastManifestStatus = "rollback: yamabiko.exe restored after connect failure"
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
    # Do not start yamabiko if the user has stopped it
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
        $useEtag = if ($isHealthy -and $state.nodesEtag) { $state.nodesEtag } else { "" }
        $cloud = Fetch-CloudConfig -Url $cfg.SubscriptionUrl -IfNoneMatch $useEtag

        if ($cloud.NotModified) {
            # Healthy and nodes unchanged (HTTP 304): check manifest at most every 6 hours
            $needManifest = $false
            if ((-not $SkipSelfUpdate) -and (-not [string]::IsNullOrWhiteSpace($state.lastManifestUrl))) {
                if ([string]::IsNullOrWhiteSpace($state.lastManifestCheck)) {
                    $needManifest = $true
                } else {
                    try {
                        $lastMt = [datetime]::Parse($state.lastManifestCheck)
                        if (((Get-Date) - $lastMt).TotalHours -ge 6) { $needManifest = $true }
                    } catch {
                        $needManifest = $true
                    }
                }
            }
            if ($needManifest) {
                $state.lastManifestCheck = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                $manifestRes = Sync-Manifest -ManifestUrl $state.lastManifestUrl -State $state
                if ($manifestRes.SelfUpdated) {
                    Invoke-UpdatedSelf
                }
                if ($manifestRes.RestartNeeded) {
                    $fullCloud = Fetch-CloudConfig -Url $cfg.SubscriptionUrl
                    if ($fullCloud -and $fullCloud.Ok) {
                        $conn = Connect-WithFailover -Candidates $fullCloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -PreferredActive $cfg.Active -DefaultTunAddr $fullCloud.TunAddr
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

        if (-not $cloud.Ok) {
            $state.lastSyncStatus = "error: $($cloud.Error)"
            Save-State -State $state
            return
        }

        $state.cachedNodes = @($cloud.ParsedNodes)

        $desiredMins = Get-DesiredCheckMinutes -Cloud $cloud
        if ($desiredMins -ne [int]$state.checkIntervalMinutes) {
            $state.checkIntervalMinutes = $desiredMins
            $state.checkIntervalHours = [Math]::Max(1, [int][Math]::Ceiling($desiredMins / 60.0))
            Register-CheckTask -IntervalMinutes $desiredMins | Out-Null
        }

        if ($null -ne $cloud.Autostart) {
            Set-Autostart -Enabled ([bool]$cloud.Autostart)
            $state.autostart = [bool]$cloud.Autostart
        } else {
            $state.autostart = Get-AutostartEnabled
        }

        if (($cloud.NodesHash -ne $state.nodesHash) -or (-not $isHealthy)) {
            $isFailoverOnly = ($cloud.NodesHash -eq $state.nodesHash) -and (-not $isHealthy)
            $conn = Connect-WithFailover -Candidates $cloud.ParsedNodes -SubscriptionUrl $cfg.SubscriptionUrl -DefaultTunAddr $cloud.TunAddr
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
            $exeBak = Join-Path $BaseDir "yamabiko.exe.bak"
            if ((-not $conn.Connected) -and $manifestRes.ExeUpdated -and (Test-Path $exeBak -PathType Leaf)) {
                Stop-YamabikoCore -KeepCheckTask
                Start-Sleep -Milliseconds 300
                Copy-Item -Path $exeBak -Destination $ExePath -Force
                $state.lastManifestStatus = "rollback: yamabiko.exe restored after connect failure"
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
    }
}

function Start-WatchLoop {
    $existing = Get-WatchdogProcess
    if ($existing -and $existing.Id -ne $PID) {
        return
    }
    [System.IO.File]::WriteAllText($WatchPidFile, [string]$PID, $Utf8NoBom)
    try {
        $firstIter = $true
        while (Get-YamabikoProcess) {
            $st = Get-State
            $sleepMins = if ([int]$st.checkIntervalMinutes -gt 0) {
                [Math]::Max(1, [Math]::Min(1440, [int]$st.checkIntervalMinutes))
            } else {
                5
            }
            $totalTicks = [int]($sleepMins * 6)
            for ($i = 0; $i -lt $totalTicks; $i++) {
                Start-Sleep -Seconds 10
                if (-not (Get-YamabikoProcess)) { return }
            }
            if ($firstIter) {
                $firstIter = $false
                $script:SkipSelfUpdate = $false
            }
            Invoke-CheckUpdate
        }
    } finally {
        try {
            if (Test-Path $WatchPidFile -PathType Leaf) {
                $curPid = (Get-Content -Path $WatchPidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
                if ($curPid -and $curPid.Trim() -eq [string]$PID) {
                    Remove-Item -Path $WatchPidFile -Force -ErrorAction SilentlyContinue
                }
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
    $state = Get-State
    $cfg = Read-TomlInfo
    $st = $null
    try {
        $st = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 2
    } catch { }

    $cached = if ($state.cachedNodes) { @($state.cachedNodes) } else { @() }
    $runtimeExits = if ($st -and $st.exits) { @($st.exits) } else { @() }
    $activeName = if ($st -and $st.active) { [string]$st.active } else { [string]$cfg.Active }

    $displayItems = @()
    if ($cached.Count -gt 0) {
        foreach ($n in $cached) {
            $tag = if ($n.Look -eq "quic") { " [QUIC拟态: $(if ($n.Sni) { $n.Sni } else { 'www.cloudflare.com' })]" } else { "" }
            $displayItems += [PSCustomObject]@{ Name = [string]$n.Name; Tag = $tag; Node = $n }
        }
    } elseif ($runtimeExits.Count -gt 0) {
        foreach ($ex in $runtimeExits) {
            $displayItems += [PSCustomObject]@{ Name = [string]$ex; Tag = ""; Node = $null }
        }
    } else {
        Write-Host "[ERROR] 当前没有可切换的节点，请先运行 启动.bat。" -ForegroundColor Red
        exit 1
    }

    $targetName = $ExitName.Trim()
    if ([string]::IsNullOrWhiteSpace($targetName)) {
        Write-Host "当前活跃节点：$(if ($activeName) { $activeName } else { '未运行' })" -ForegroundColor Cyan
        Write-Host "可用节点："
        for ($i = 0; $i -lt $displayItems.Count; $i++) {
            $item = $displayItems[$i]
            $mark = if ($st -and $item.Name -eq $activeName) { "  [当前]" } else { "" }
            $color = if ($st -and $item.Name -eq $activeName) { "Green" } else { "White" }
            Write-Host ("  [{0}] {1}{2}{3}" -f ($i + 1), $item.Name, $item.Tag, $mark) -ForegroundColor $color
        }
        Write-Host ""
        $pick = Read-Host "输入编号或节点名一键切换（直接回车取消）"
        if ([string]::IsNullOrWhiteSpace($pick)) {
            Write-Host "已取消切换。"
            return
        }
        $targetName = $pick.Trim()
    }

    if ($targetName -match '^\d+$') {
        $idx = [int]$targetName - 1
        if ($idx -lt 0 -or $idx -ge $displayItems.Count) {
            Write-Host "[ERROR] 无效编号: $targetName（请输入 1-$($displayItems.Count)）" -ForegroundColor Red
            exit 1
        }
        $targetName = $displayItems[$idx].Name
    }

    $matchedEntry = $displayItems | Where-Object { $_.Name -ieq $targetName } | Select-Object -First 1
    if ($matchedEntry) { $targetName = $matchedEntry.Name }

    # Fast path: hot-switch inside the running yamabiko instance when target shares the same ProfileKey
    if ($st -and ($runtimeExits -contains $targetName)) {
        try {
            $encTarget = [uri]::EscapeDataString($targetName)
            Invoke-YamabikoControl -Method POST -Path "/switch?exit=$encTarget" -TimeoutSec 25 -Raw | Out-Null
            Start-Sleep -Milliseconds 1200
            $after = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 3
            $rtt = if ($after.stats -and $after.stats.rtt_ms -gt 0) { " | RTT: $([math]::Round([double]$after.stats.rtt_ms, 1)) ms" } else { "" }
            Write-Host "[OK] 已切换到: $($after.active)$rtt" -ForegroundColor Green
            if (-not [string]::IsNullOrWhiteSpace($cfg.SubscriptionUrl)) {
                Report-ActiveExitToCloud -Url $cfg.SubscriptionUrl -Etag $state.nodesEtag
            }
            return
        } catch {
            Write-Host "[ERROR] 热切换失败：$($_.Exception.Message)" -ForegroundColor Red
            exit 1
        }
    }

    # Cross-profile path: rewrite yamabiko-v2rayn.toml and restart yamabiko.exe cleanly
    if ($matchedEntry -and $null -ne $matchedEntry.Node) {
        $targetNode = $matchedEntry.Node
        Write-Host "正在跨协议切换至：$($targetNode.Name)$($matchedEntry.Tag)..." -ForegroundColor Cyan
        Write-TomlForNode -SelectedNode $targetNode -AllNodes $cached -SubscriptionUrl $cfg.SubscriptionUrl -DefaultTunAddr $state.tunAddr
        Stop-YamabikoCore -KeepCheckTask
        Start-Sleep -Milliseconds 350
        $startRes = Start-YamabikoCore
        if (-not $startRes.Started) {
            Write-Host "[ERROR] 启动失败：$($startRes.Error)" -ForegroundColor Red
            exit 1
        }
        $conn = Wait-ConnectionReady -TimeoutSeconds $PerNodeTimeoutSeconds
        if ($conn.Connected) {
            $rtt = ""
            try {
                $after = Invoke-YamabikoControl -Method GET -Path "/status" -TimeoutSec 3
                if ($after.stats -and $after.stats.rtt_ms -gt 0) {
                    $rtt = " | RTT: $([math]::Round([double]$after.stats.rtt_ms, 1)) ms"
                }
            } catch { }
            Write-Host "[OK] 已切换到: $($conn.Active)$rtt" -ForegroundColor Green
            if (-not [string]::IsNullOrWhiteSpace($cfg.SubscriptionUrl)) {
                Report-ActiveExitToCloud -Url $cfg.SubscriptionUrl -Etag $state.nodesEtag
            }
            return
        }
        Write-Host "[ERROR] 切换失败：$($conn.Reason)" -ForegroundColor Red
        exit 1
    }

    Write-Host "[ERROR] 未找到节点：$targetName" -ForegroundColor Red
    exit 1
}

# endregion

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
        Show-Status
    }
    "switch" {
        Switch-Exit -ExitName $Target
    }
}
