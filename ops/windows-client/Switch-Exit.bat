@echo off
setlocal EnableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
set "PS=%WINDIR%\System32\WindowsPowerShell\v1.0\powershell.exe"

:menu
echo.
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$e=[char]27; $s=Get-Content -Raw -Encoding UTF8 '.state.json' | ConvertFrom-Json; $a=''; try { $a=(Invoke-RestMethod 'http://127.0.0.1:9301/status' -TimeoutSec 2).active } catch {}; $clean={ param($t) ([string]$t -replace '[\x00-\x1F\x7F]','?') }; Write-Host ($e+'[1;32m当前活跃节点：'+(& $clean $a)+$e+'[0m'); Write-Host '可用节点：'; $i=0; foreach ($n in @($s.cachedNodes)) { $i++; $nm=& $clean $n.Name; if ($n.Name -eq $a) { Write-Host ($e+'[1;32m  [{0}] {1}  [当前]'+$e+'[0m' -f $i, $nm) } else { Write-Host ('  [{0}] {1}' -f $i, $nm) } }"
echo.
set "pick="
set /p "pick=输入编号切换节点（直接回车退出）："
if not defined pick goto done
if "%pick%"=="" goto done
echo "%pick%"| findstr /R "^"[0-9][0-9]*"$" >nul
if not errorlevel 1 goto doswitch
echo 无效编号，请输入数字编号。
goto menu
:doswitch
"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0manager.ps1" switch "%pick%"
goto menu

:done
echo 已退出。
endlocal
exit /b 0
