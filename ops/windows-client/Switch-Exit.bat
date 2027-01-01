@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"
set "PS=%WINDIR%\System32\WindowsPowerShell\v1.0\powershell.exe"
rem Switch-Exit.bat 2.6 - pure ASCII on purpose: Chinese text is built from
rem Unicode codepoints in PowerShell, so no codepage (GBK/UTF-8) or sync
rem transcoding can garble it. Do not paste literal Chinese into this file.

:menu
echo.
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$e=[char]27; $u={param($c) -join ($c|ForEach-Object{[char]$_})}; $s=Get-Content -Raw -Encoding UTF8 '.state.json' | ConvertFrom-Json; $a=''; try { $a=(Invoke-RestMethod 'http://127.0.0.1:9301/status' -TimeoutSec 2).active } catch {}; $clean={ param($t) ([string]$t -replace '[\x00-\x1F\x7F]','?') }; Write-Host ($e+'[1;32m'+(& $u @(0x5F53,0x524D,0x6D3B,0x8DC3,0x8282,0x70B9,0xFF1A))+(& $clean $a)+$e+'[0m'); Write-Host (& $u @(0x53EF,0x7528,0x8282,0x70B9,0xFF1A)); $i=0; foreach ($n in @($s.cachedNodes)) { $i++; $nm=& $clean $n.Name; if ($n.Name -eq $a) { Write-Host (($e+'[1;32m  [{0}] {1}  ['+(& $u @(0x5F53,0x524D))+']'+$e+'[0m') -f $i, $nm) } else { Write-Host ('  [{0}] {1}' -f $i, $nm) } }"
echo.
set "pick="
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$u={param($c) -join ($c|ForEach-Object{[char]$_})}; Write-Host -NoNewline (& $u @(0x8F93,0x5165,0x7F16,0x53F7,0x5207,0x6362,0x8282,0x70B9,0xFF08,0x76F4,0x63A5,0x56DE,0x8F66,0x9000,0x51FA,0xFF09,0xFF1A))"
set /p "pick="
if not defined pick goto done
if "%pick%"=="" goto done
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "if ($env:pick -match '^\s*[0-9]+\s*$') { exit 0 } else { exit 1 }"
if not errorlevel 1 goto doswitch
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$u={param($c) -join ($c|ForEach-Object{[char]$_})}; Write-Host (& $u @(0x65E0,0x6548,0x7F16,0x53F7,0xFF0C,0x8BF7,0x8F93,0x5165,0x6570,0x5B57,0x7F16,0x53F7,0x3002))"
goto menu
:doswitch
"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0manager.ps1" switch "%pick%"
goto menu

:done
"%PS%" -NoProfile -ExecutionPolicy Bypass -Command "$u={param($c) -join ($c|ForEach-Object{[char]$_})}; Write-Host (& $u @(0x5DF2,0x9000,0x51FA,0x3002))"
endlocal
exit /b 0
