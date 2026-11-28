@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\build-release.ps1" %*
if errorlevel 1 (
    echo.
    echo [ERROR] Ошибка при сборке релиза.
    pause
    exit /b %errorlevel%
)
