# start-mesh 1.5
param(
    [string]$Name = "",
    [switch]$Quiet
)
$ErrorActionPreference = "Stop"
$MeshDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ParentDir = Split-Path -Parent $MeshDir
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Say([string]$m) { if (-not $Quiet) { Write-Host $m } }
function Protect-PrivateFile([string]$Path) {
    try {
        if (-not (Test-Path $Path -PathType Leaf)) { return }
        $icacls = Join-Path $env:WINDIR "System32\icacls.exe"
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        & $icacls $Path /inheritance:r /grant:r "*${sid}:F" "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
    } catch { }
}

function Test-MeshAlreadyRunning {
    # Only trust 9302 when the listener is a yamabiko.exe from this
    # install; 403 from /mesh also proves the control plane is up.
    $ownerOk = $false
    try {
        $conns = @(Get-NetTCPConnection -LocalAddress "127.0.0.1" -LocalPort 9302 -State Listen -ErrorAction Stop)
        foreach ($c in $conns) {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$c.OwningProcess)" -ErrorAction SilentlyContinue
            $pPath = if ($cim) { [string]$cim.ExecutablePath } else { "" }
            if (-not $pPath) { continue }
            $full = [System.IO.Path]::GetFullPath($pPath)
            if ($full -ieq [System.IO.Path]::GetFullPath((Join-Path $ParentDir "yamabiko.exe"))) {
                $ownerOk = $true
                break
            }
        }
    } catch { }
    if (-not $ownerOk) { return $false }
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

try {
    if (Test-MeshAlreadyRunning) { Say "Mesh 组网已在运行。"; exit 0 }
    # Scheme A: Mesh shares the main install's yamabiko.exe (parent
    # dir). No second copy in the Mesh dir, and searching wider would
    # widen the plant-an-exe surface for this elevated script.
    $exe = Join-Path $ParentDir "yamabiko.exe"
    if (-not (Test-Path $exe -PathType Leaf)) { $exe = $null }
    if (-not $exe) { throw "未找到 yamabiko.exe，无法启动 Mesh 组网" }
    if ($Name) {
        if ($Name -notmatch '^[A-Za-z0-9._-]{1,64}$') { throw "Mesh 设备名不合法" }
        [System.IO.File]::WriteAllText((Join-Path $MeshDir "mesh-name.txt"), $Name, $Utf8NoBom)
    }
    $mainCfg = Join-Path $ParentDir "yamabiko-v2rayn.toml"
    $subUrl = ""
    if (Test-Path $mainCfg -PathType Leaf) {
        $raw = [System.IO.File]::ReadAllText($mainCfg, [System.Text.Encoding]::UTF8)
        if ($raw -match '(?ms)\[subscription\].*?url\s*=\s*"([^"]+)"') { $subUrl = $matches[1] }
    }
    if (-not (Test-Path (Join-Path $MeshDir "mesh.toml") -PathType Leaf)) {
        if (-not $subUrl) { throw "未配置订阅地址，无法获取 Mesh 邀请" }
        if ($subUrl -notmatch 'nodes\.txt') {
            throw "订阅地址格式异常，无法推导 Mesh 邀请地址"
        }
        $inviteUrl = $subUrl -replace 'nodes\.txt.*$', 'mesh-invite'
        $inviteUri = $null
        if (-not [uri]::TryCreate($inviteUrl, [System.UriKind]::Absolute, [ref]$inviteUri) -or $inviteUri.Scheme -ne "https") {
            throw "Mesh 邀请地址必须使用 https"
        }
        Say "正在获取 Mesh 组网邀请..."
        # Invite URL carries the subscription slug: fetch via System32
        # curl with the URL on stdin (not the process command line),
        # https-only redirects and a 64KB cap.
        $curlExe = Join-Path $env:WINDIR "System32\curl.exe"
        if (Test-Path $curlExe -PathType Leaf) {
            $escUrl = $inviteUrl.Replace('\', '\\').Replace('"', '\"')
            $inviteJson = ('url = "' + $escUrl + '"' + "`n") |
                & $curlExe -fsS --proto "=https" --proto-redir "=https" --max-redirs 3 --max-filesize 65536 --max-time 20 -K -
            if ($LASTEXITCODE -ne 0) { throw "获取 Mesh 邀请失败 (curl exit $LASTEXITCODE)" }
            $resp = ($inviteJson | Out-String) | ConvertFrom-Json
        } else {
            $resp = Invoke-RestMethod -Uri $inviteUrl -TimeoutSec 20 -MaximumRedirection 0
        }
        if (-not $resp.invite) { throw "面板未返回 Mesh 邀请" }
        Say "正在加入 Mesh 组网..."
        & $exe mesh join $MeshDir $resp.invite
        if ($LASTEXITCODE -ne 0) { throw "加入 Mesh 组网失败 (exit $LASTEXITCODE)" }
    }
    $cfgPath = Join-Path $MeshDir "mesh-client.toml"
    # Build the Mesh config from mesh.toml (the panel-written,
    # mesh-only config: own tun-addr, no exit, no SOCKS), NOT by
    # copying the main client config. A main-config copy makes the
    # Mesh process a second full client fighting the running core
    # for socks-listen 1081 and the same tun-addr; it exited
    # immediately on ASU (2027-01-01) with no log to show why.
    # Only two lines are rewritten: control (top-level key; a
    # [control] table is rejected as unknown) and [mesh] dir
    # (identity lives directly in $MeshDir under scheme A, while
    # mesh.toml still says dir = "mesh" from the sibling layout).
    $meshToml = Join-Path $MeshDir "mesh.toml"
    if (Test-Path $meshToml -PathType Leaf) {
        $srcLines = [System.IO.File]::ReadAllLines($meshToml, [System.Text.Encoding]::UTF8)
        $lines = @()
        $inMesh = $false
        $sawControl = $false
        $sawDir = $false
        foreach ($ln in $srcLines) {
            if ($ln -match '^\s*\[([^\]]+)\]') {
                $inMesh = ($matches[1].Trim() -ieq "mesh")
                $lines += $ln
                continue
            }
            if (-not $inMesh -and $ln -match '^\s*control\s*=') {
                if (-not $sawControl) { $lines += "control = `"127.0.0.1:9302`""; $sawControl = $true }
                continue
            }
            if ($inMesh -and $ln -match '^\s*dir\s*=') {
                if (-not $sawDir) { $lines += "dir = `"$($MeshDir.Replace('\','/'))`""; $sawDir = $true }
                continue
            }
            $lines += $ln
        }
        if (-not $sawControl) { $lines = @("control = `"127.0.0.1:9302`"") + $lines }
        if (-not $sawDir) { $lines += @("", "[mesh]", "dir = `"$($MeshDir.Replace('\','/'))`"") }
    } else {
        # No mesh.toml yet (join above should have created one):
        # minimal mesh-only config, never a main-config copy.
        $lines = @("control = `"127.0.0.1:9302`"", "", "[mesh]", "find = true", "dir = `"$($MeshDir.Replace('\','/'))`"")
    }
    # Strip the subscription URL from the Mesh copy: the Mesh core
    # does not need it, and every extra copy is another credential
    # at rest. Node password stays (the core needs it) under ACL.
    $filtered = @()
    $inSub = $false
    foreach ($ln in $lines) {
        if ($ln -match '^\s*\[subscription\]\s*$') { $inSub = $true; continue }
        if ($inSub -and $ln -match '^\s*\[') { $inSub = $false }
        if ($inSub) { continue }
        $filtered += $ln
    }
    $lines = $filtered
    [System.IO.File]::WriteAllText($cfgPath, (($lines -join "`r`n") + "`r`n"), $Utf8NoBom)
    # mesh-client.toml carries node passwords + subscription URL:
    # restrict to Administrators + SYSTEM + the current user.
    Protect-PrivateFile $cfgPath
    Protect-PrivateFile (Join-Path $MeshDir "mesh.toml")
    Protect-PrivateFile (Join-Path $MeshDir "mesh-name.txt")
    # A present-but-invalid Authenticode signature is fatal (unsigned
    # is currently expected; manager hash-pins gate elevation).
    try {
        $sig = Get-AuthenticodeSignature -FilePath $exe
        if ($sig.Status -notin @("Valid", "NotSigned")) {
            throw "yamabiko.exe 签名状态异常：$($sig.Status)，拒绝启动 Mesh"
        }
    } catch {
        if ($_.Exception.Message -like "*签名状态异常*") { throw }
    }
    Say "正在启动 Mesh 组网..."
    # Redirect stdout/stderr to mesh.out/err.log (1.3 dropped this
    # and a Mesh that exited instantly left no evidence at all).
    $proc = Start-Process -FilePath $exe -ArgumentList @("-config", "`"$cfgPath`"") -WindowStyle Hidden -WorkingDirectory $MeshDir -RedirectStandardOutput (Join-Path $MeshDir "mesh.out.log") -RedirectStandardError (Join-Path $MeshDir "mesh.err.log") -PassThru
    $deadline = (Get-Date).AddSeconds(10)
    $up = $false
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) { break }
        if (Test-MeshAlreadyRunning) { $up = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $up) {
        $errTail = ""
        try {
            $errFile = Join-Path $MeshDir "mesh.err.log"
            if (Test-Path $errFile -PathType Leaf) {
                $errTail = ((Get-Content $errFile -Tail 3 -Encoding UTF8 -ErrorAction Stop) -join " | ")
            }
        } catch { }
        throw "Mesh 进程启动后控制端口 9302 未就绪（进程已退出=$($proc.HasExited)）$errTail"
    }
    Say "Mesh 组网已启动。"
} catch {
    Write-Host "提示：Mesh 组网启动失败（$($_.Exception.Message)），不影响主代理。" -ForegroundColor Yellow
    exit 1
}
