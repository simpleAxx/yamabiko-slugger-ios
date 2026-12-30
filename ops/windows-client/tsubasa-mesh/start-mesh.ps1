param(
    [string]$Name = "",
    [switch]$Quiet
)
$ErrorActionPreference = "Stop"
$MeshDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ParentDir = Split-Path -Parent $MeshDir
function Say([string]$m) { if (-not $Quiet) { Write-Host $m } }
try {
    try { $null = Invoke-RestMethod -Uri "http://127.0.0.1:9302/mesh" -TimeoutSec 2; Say "Mesh 组网已在运行。"; exit 0 } catch { }
    $exe = $null
    foreach ($c in @((Join-Path $ParentDir "yamabiko.exe"), (Join-Path $MeshDir "yamabiko.exe"), (Join-Path (Split-Path -Parent $ParentDir) "yamabiko.exe"))) {
        if (Test-Path $c -PathType Leaf) { $exe = $c; break }
    }
    if (-not $exe) { throw "未找到 yamabiko.exe，无法启动 Mesh 组网" }
    if ($Name) { [System.IO.File]::WriteAllText((Join-Path $MeshDir "mesh-name.txt"), $Name) }
    $mainCfg = Join-Path $ParentDir "yamabiko-v2rayn.toml"
    $subUrl = ""
    if (Test-Path $mainCfg -PathType Leaf) {
        $raw = Get-Content $mainCfg -Raw
        if ($raw -match '(?ms)\[subscription\].*?url\s*=\s*"([^"]+)"') { $subUrl = $matches[1] }
    }
    if (-not (Test-Path (Join-Path $MeshDir "mesh.toml") -PathType Leaf)) {
        if (-not $subUrl) { throw "未配置订阅地址，无法获取 Mesh 邀请" }
        $inviteUrl = $subUrl -replace 'nodes\.txt.*$', 'mesh-invite'
        Say "正在获取 Mesh 组网邀请..."
        $resp = Invoke-RestMethod -Uri $inviteUrl -TimeoutSec 20
        if (-not $resp.invite) { throw "面板未返回 Mesh 邀请" }
        Say "正在加入 Mesh 组网..."
        & $exe mesh join $MeshDir $resp.invite
        if ($LASTEXITCODE -ne 0) { throw "加入 Mesh 组网失败 (exit $LASTEXITCODE)" }
    }
    $cfgPath = Join-Path $MeshDir "mesh-client.toml"
    $lines = @()
    if (Test-Path $mainCfg -PathType Leaf) { $lines += (Get-Content $mainCfg) }
    $lines += @("", "[mesh]", "dir = `"$($MeshDir.Replace('\','/'))`"", "", "[control]", "listen = `"127.0.0.1:9302`"")
    [System.IO.File]::WriteAllLines($cfgPath, $lines)
    Say "正在启动 Mesh 组网..."
    Start-Process -FilePath $exe -ArgumentList @("-config", "`"$cfgPath`"") -WindowStyle Hidden -WorkingDirectory $MeshDir | Out-Null
    Say "Mesh 组网已启动。"
} catch {
    Write-Host "提示：Mesh 组网启动失败（$($_.Exception.Message)），不影响主代理。" -ForegroundColor Yellow
    exit 1
}
