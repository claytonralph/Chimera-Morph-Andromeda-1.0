@echo off
rem SPDX-License-Identifier: Apache-2.0
rem Removes Chimera: asks for administrator rights, then runs Uninstall-Chimera.ps1
rem for this run only, whatever the machine's script execution policy is.
net session >nul 2>&1
if errorlevel 1 (
    set "CHIMERA_INSTALLER=%~f0"
    powershell.exe -NoProfile -Command "Start-Process -FilePath $env:CHIMERA_INSTALLER -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Uninstall-Chimera.ps1" -Remove
if errorlevel 1 echo Chimera was not removed. See the error above.
pause
