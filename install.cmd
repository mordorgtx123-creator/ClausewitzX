@echo off
setlocal
chcp 65001 >nul
title ClausewitzX Installer

set "SCRIPT=%~dp0app\scripts\deploy.ps1"
if not exist "%SCRIPT%" set "SCRIPT=%~dp0deploy.ps1"

if not exist "%SCRIPT%" (
    echo [ERROR] deploy.ps1 not found. Extract the full archive and try again.
    pause
    exit /b 1
)

if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -GameDir "%~1"
)

set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [ERROR] Installation failed with code %RC%.
    echo Tip: Drag your "Hearts of Iron IV" folder onto install.cmd if auto-detect fails.
)
echo.
pause
exit /b %RC%
