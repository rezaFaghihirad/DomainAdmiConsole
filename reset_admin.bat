@echo off
setlocal
rem ===== Reset admin users of the web console (keep clients/history) =====
rem Run this when the 2FA QR code from /setup was lost.
chcp 65001 >nul
cd /d "%~dp0"

if exist "venv\Scripts\python.exe" (
    set "PYEXE=%~dp0venv\Scripts\python.exe"
) else (
    set "PYEXE=python"
)

echo NOTE: stop the running console first (close its window or press Ctrl+C).
"%PYEXE%" scripts\reset_admin.py
pause
