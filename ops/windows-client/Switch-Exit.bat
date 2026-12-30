@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

:menu
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$e=[char]27; $s=Get-Content -Raw '.state.json' | ConvertFrom-Json; $a=''; try { $a=(Invoke-RestMethod 'http://127.0.0.1:9301/status' -TimeoutSec 2).active } catch {}; Write-Host (\"$e[1;32m当前活跃节点：$a$e[0m\"); Write-Host '可用节点：'; $i=0; foreach ($n in @($s.cachedNodes)) { $i++; if ($n.Name -eq $a) { Write-Host (\"$e[1;32m  [{0}] {1}  [当前]$e[0m\" -f $i, $n.Name) } else { Write-Host (\"  [{0}] {1}\" -f $i, $n.Name) } }"
echo.
set "pick="
set /p "pick=输入编号切换节点（直接回车退出）："
if not defined pick goto done
if "%pick%"=="" goto done
echo %pick%| findstr /R "^[0-9][0-9]*$" >nul
if not errorlevel 1 goto doswitch
echo 无效编号，请重新输入。
goto menu
:doswitch
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0manager.ps1" switch %pick%
goto menu

:done
echo 已退出。
endlocal
exit /b 0
