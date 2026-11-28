@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\commit-and-push.ps1" %*
if errorlevel 1 (
    echo.
    echo [ERROR] Ошибка при выполнении commit-and-push.
    pause
    exit /b %errorlevel%
)
