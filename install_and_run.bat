@echo off
setlocal
rem ===== Remote Admin Console - install and run (Windows) =====
rem NOTE: this file must stay pure ASCII. Persian text here breaks cmd.exe
rem codepage parsing (garbage "is not recognized" errors).
chcp 65001 >nul
cd /d "%~dp0"

where py >nul 2>nul
if errorlevel 1 (
    where python >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] Python 3 not found. Install Python 3.10 or newer from python.org then run this file again.
        pause
        exit /b 1
    )
    set "PY=python"
) else (
    set "PY=py"
)

if not exist "venv\Scripts\python.exe" (
    echo Creating virtual environment...
    %PY% -3 -m venv venv
)

set "PYEXE=%~dp0venv\Scripts\python.exe"
if not exist "%PYEXE%" (
    echo [WARN] Could not create venv - falling back to system Python.
    set "PYEXE=python"
)

if exist "vendor\*.whl" (
    echo Installing dependencies OFFLINE from the vendor folder - no internet needed...
    "%PYEXE%" -m pip install --no-index --find-links "%~dp0vendor" -r requirements.txt
) else (
    echo Installing dependencies - first run may take a few minutes...
    "%PYEXE%" -m pip install --upgrade pip >nul 2>nul
    "%PYEXE%" -m pip install --timeout 60 --retries 5 -r requirements.txt
)
if errorlevel 1 (
    echo [ERROR] Dependency installation failed. Diagnostics:
    "%PYEXE%" --version
    "%PYEXE%" -c "import struct; print('Architecture:', '64-bit' if struct.calcsize('P')*8==64 else '32-bit')"
    echo   - If this server cannot reach pypi.org, keep the "vendor" folder
    echo     next to this bat - installation then runs fully offline.
    echo   - If your network requires a proxy, set it first, e.g.:
    echo     set HTTPS_PROXY=http://proxy.yourdomain.local:8080
    echo   - If the Python version printed above is outside 3.9-3.14, report
    echo     it so matching wheels can be added to the vendor folder.
    pause
    exit /b 1
)

echo.
echo ============================================
echo   Starting Remote Admin Console...
echo   Open the URL that is printed below.
echo ============================================
"%PYEXE%" run.py
pause
