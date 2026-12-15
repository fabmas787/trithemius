@echo off
REM ==============================================================================
REM Trithemius — Automated Setup for Windows
REM ==============================================================================

setlocal enabledelayedexpansion

echo ======================================================================
echo           TRITHEMIUS — Automated Setup for Windows
echo ======================================================================
echo.

REM 1. Check Python
echo [1/3] Checking Python installation...
set "PY_CMD="

where python >nul 2>nul
if %ERRORLEVEL% equ 0 (
    set "PY_CMD=python"
) else (
    where py >nul 2>nul
    if %ERRORLEVEL% equ 0 (
        set "PY_CMD=py -3"
    )
)

if "%PY_CMD%"=="" (
    echo [!] ERROR: Python 3 was not found on your system!
    echo     Please install Python 3.10+ from https://www.python.org/downloads/
    echo     IMPORTANT: Check the box "Add python.exe to PATH" during installation!
    pause
    exit /b 1
)

echo   Found Python command: %PY_CMD%
%PY_CMD% --version

REM 2. Virtual Environment
echo.
echo [2/3] Setting up Python virtual environment (venv)...
if not exist "venv" (
    echo   Creating virtual environment in venv\...
    %PY_CMD% -m venv venv
    if %ERRORLEVEL% neq 0 (
        echo   [!] Failed to create venv. Ensure virtualenv module is available.
        pause
        exit /b 1
    )
    echo   Virtual environment created successfully.
) else (
    echo   Existing virtual environment found.
)

REM 3. Activate & Install Dependencies
echo.
echo [3/3] Installing Python dependencies...
call venv\Scripts\activate.bat
python -m pip install --upgrade pip --quiet
python -m pip install -r requirements.txt
if %ERRORLEVEL% neq 0 (
    echo   [!] Dependency installation encountered errors.
    pause
    exit /b 1
)
python -m pip install --no-deps --no-build-isolation -e . --quiet
if %ERRORLEVEL% neq 0 (
    echo   [!] Editable trithemius CLI install skipped; use python trithemius.py.
)
echo   All Python dependencies installed successfully.

echo.
echo ======================================================================
echo                    SETUP COMPLETED SUCCESSFULLY!
echo ======================================================================
echo.
echo To start the Trithemius Terminal Workstation, double click:
echo   start.bat
echo.
echo Or run in terminal:
echo   venv\Scripts\activate
echo   python trithemius.py
echo.
pause
