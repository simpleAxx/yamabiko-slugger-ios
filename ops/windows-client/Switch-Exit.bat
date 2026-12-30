@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

:menu
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$s=Get-Content -Raw '.state.json' | ConvertFrom-Json; $a=''; try { $a=(Invoke-RestMethod 'http://127.0.0.1:9301/status' -TimeoutSec 2).active } catch {}; Write-Host \"当前活跃节点：$a\" -ForegroundColor Cyan; Write-Host '可用节点：'; $i=0; foreach ($n in @($s.cachedNodes)) { $i++; $mark=''; if ($n.Name -eq $a) { $mark='  [当前]' }; Write-Host (\"  [{0}] {1}{2}\" -f $i, $n.Name, $mark) }"
echo.
set "pick="
set /p "pick=输入编号切换节点（直接回车退出）："
if not defined pick goto done
if "%pick%"=="" goto done
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0manager.ps1" switch %pick%
goto menu

:done
echo 已退出。
endlocal
exit /b 0
