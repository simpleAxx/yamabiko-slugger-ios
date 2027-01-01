param(
    [string]$Name = "",
    [switch]$Quiet
)
$ErrorActionPreference = "Stop"
$MeshDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ParentDir = Split-Path -Parent $MeshDir
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Say([string]$m) { if (-not $Quiet) { Write-Host $m } }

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
        $resp = Invoke-RestMethod -Uri $inviteUrl -TimeoutSec 20
        if (-not $resp.invite) { throw "面板未返回 Mesh 邀请" }
        Say "正在加入 Mesh 组网..."
        & $exe mesh join $MeshDir $resp.invite
        if ($LASTEXITCODE -ne 0) { throw "加入 Mesh 组网失败 (exit $LASTEXITCODE)" }
    }
    $cfgPath = Join-Path $MeshDir "mesh-client.toml"
    # Control endpoint is a top-level "control" key in this config
    # format; a [control] table with listen= is rejected as unknown
    # (314.03, found on ASU). It must precede any [section], and the
    # main config's own control=9301 line must not be duplicated.
    $lines = @("control = `"127.0.0.1:9302`"")
    if (Test-Path $mainCfg -PathType Leaf) {
        # Explicit UTF8: PS5.1 Get-Content defaults to ANSI and would
        # corrupt non-ASCII node names/passwords in the copy.
        $lines += @([System.IO.File]::ReadAllLines($mainCfg, [System.Text.Encoding]::UTF8) |
            Where-Object { $_ -notmatch '^\s*control\s*=' })
    }
    $lines += @("", "[mesh]", "dir = `"$($MeshDir.Replace('\','/'))`"")
    [System.IO.File]::WriteAllText($cfgPath, (($lines -join "`r`n") + "`r`n"), $Utf8NoBom)
    # mesh-client.toml carries node passwords + subscription URL:
    # restrict to Administrators + SYSTEM + the current user.
    try {
        $icacls = Join-Path $env:WINDIR "System32\icacls.exe"
        & $icacls $cfgPath /inheritance:r /grant:r "*S-1-5-32-544:F" "*S-1-5-18:F" "$($env:USERDOMAIN)\$($env:USERNAME):F" | Out-Null
    } catch { }
    Say "正在启动 Mesh 组网..."
    $proc = Start-Process -FilePath $exe -ArgumentList @("-config", "`"$cfgPath`"") -WindowStyle Hidden -WorkingDirectory $MeshDir -PassThru
    $deadline = (Get-Date).AddSeconds(10)
    $up = $false
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) { break }
        if (Test-MeshAlreadyRunning) { $up = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $up) {
        throw "Mesh 进程启动后控制端口 9302 未就绪（进程已退出=$($proc.HasExited)）"
    }
    Say "Mesh 组网已启动。"
} catch {
    Write-Host "提示：Mesh 组网启动失败（$($_.Exception.Message)），不影响主代理。" -ForegroundColor Yellow
    exit 1
}
