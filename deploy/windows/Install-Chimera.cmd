@echo off
rem SPDX-License-Identifier: Apache-2.0
rem Chimera installer: asks for administrator rights, then runs Install-Chimera.ps1
rem for this run only, whatever the machine's script execution policy is.
net session >nul 2>&1
if errorlevel 1 (
    set "CHIMERA_INSTALLER=%~f0"
    powershell.exe -NoProfile -Command "Start-Process -FilePath $env:CHIMERA_INSTALLER -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-Chimera.ps1"
if errorlevel 1 echo Installation did not complete. See the error above.
pause
