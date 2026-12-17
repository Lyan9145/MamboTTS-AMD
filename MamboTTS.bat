@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title MamboTTS v2

rem ------------------------------------------------------------------
rem MamboTTS v2 single launcher (ASCII only to avoid cmd codepage bugs;
rem the GUI itself is fully localized in Chinese).
rem
rem Launch priority:
rem   0) Re-entry guard: never repair while another window installs.
rem   1) Bundled runtime (runtime\python.exe with PySide6 preinstalled)
rem      -> launch directly, ZERO installation, works on a clean machine.
rem   2) Existing .venv (created by an older run) -> launch directly.
rem   3) Fallback: locate system Python ^>= 3.10, build .venv online.
rem Every failure path prints a hint in THIS console window.
rem ------------------------------------------------------------------

rem -- 1) Bundled embedded runtime: zero-install launch --------------
if not exist "runtime\python.exe" goto :check_lock
"runtime\python.exe" -c "import PySide6.QtWidgets, PySide6.QtSvg, PySide6.QtMultimedia, requests" >nul 2>nul
if not errorlevel 1 goto :launch_embedded
echo [MamboTTS] Bundled runtime check failed; showing diagnostic and falling back...
"runtime\python.exe" -c "import PySide6.QtWidgets, PySide6.QtSvg, PySide6.QtMultimedia, requests"

:check_lock
rem -- 2) Re-entry guard (before touching or creating .venv) ----------
if not exist ".venv_install.lock" goto :check_venv
echo [MamboTTS] Another .venv installer window appears to be running [.venv_install.lock].
echo            If no installer is running, delete .venv and .venv_install.lock, then retry.
pause
exit /b 1

:check_venv
rem -- 3) Existing .venv: launch or self-repair ----------------------
if not exist ".venv\Scripts\python.exe" goto :find_python
".venv\Scripts\python.exe" -c "import PySide6.QtWidgets, PySide6.QtSvg, PySide6.QtMultimedia, requests" >nul 2>nul
if not errorlevel 1 goto :launch_venv
echo [MamboTTS] .venv exists but dependencies are broken; repairing - remove and rebuild...
rmdir /s /q ".venv" 2>nul

:find_python
rem -- 4) Fallback: locate system Python ^>= 3.10 --------------------
set "PY_CMD="
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if not errorlevel 1 set "PY_CMD=py -3"
if defined PY_CMD goto :have_python
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if not errorlevel 1 set "PY_CMD=python"
if defined PY_CMD goto :have_python
echo [MamboTTS] ERROR: Python 3.10+ not found and the bundled runtime is missing.
echo            Re-download the full release zip, or install Python with
echo            "Add Python to PATH" checked: https://www.python.org/downloads/
pause
exit /b 1

:have_python
echo preparing > ".venv_install.lock"

echo [MamboTTS] Creating virtual environment .venv ...
%PY_CMD% -m venv .venv
if not errorlevel 1 goto :install_deps
echo [MamboTTS] ERROR: failed to create .venv. Try deleting the .venv folder and rerun.
del /q ".venv_install.lock" 2>nul
pause
exit /b 1

:install_deps
echo [MamboTTS] Installing dependencies via multi-mirror auto benchmark, 2-5 min, keep this window open...
".venv\Scripts\python.exe" -m mambotts.infra.ensure_deps
set "PIP_RC=%ERRORLEVEL%"
if "%PIP_RC%"=="0" goto :deps_ok
echo [MamboTTS] ERROR: dependency installation failed, code %PIP_RC%. Check network and rerun.
del /q ".venv_install.lock" 2>nul
pause
exit /b 1

:deps_ok
del /q ".venv_install.lock" 2>nul
echo [MamboTTS] Environment ready.

:launch_venv
if not exist ".venv\Scripts\python.exe" (
    echo [MamboTTS] ERROR: .venv\Scripts\python.exe not found; the venv may be corrupted.
    echo            Delete the .venv folder and rerun this program.
    pause
    exit /b 1
)
echo [MamboTTS] Launching main window (first engine load takes 10-30s)...
if exist ".venv\Scripts\pythonw.exe" (
    start "" /D "%~dp0" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0main.py"
) else (
    start "" /D "%~dp0" "%~dp0.venv\Scripts\python.exe" "%~dp0main.py"
)
exit /b 0

:launch_embedded
echo [MamboTTS] Launching main window with the bundled runtime (no setup needed)...
if exist "runtime\pythonw.exe" (
    start "" /D "%~dp0" "%~dp0runtime\pythonw.exe" "%~dp0main.py"
) else (
    start "" /D "%~dp0" "%~dp0runtime\python.exe" "%~dp0main.py"
)
exit /b 0
