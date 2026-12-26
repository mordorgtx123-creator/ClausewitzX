@echo off
setlocal
chcp 65001 >nul
title ClausewitzX Uninstaller

set "SCRIPT=%~dp0app\scripts\deploy.ps1"
if not exist "%SCRIPT%" set "SCRIPT=%~dp0deploy.ps1"

if not exist "%SCRIPT%" (
    echo [ERROR] deploy.ps1 not found. Extract the full archive and try again.
    pause
    exit /b 1
)

if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -Uninstall
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -GameDir "%~1" -Uninstall
)

set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [ERROR] Uninstall failed with code %RC%.
)
echo.
pause
exit /b %RC%
