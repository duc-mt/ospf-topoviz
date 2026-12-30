@echo off
rem ==============================================================================
rem Script Name:   run.bat
rem Description:   Universal launcher for OSPF TopoViz on Windows (CMD/PowerShell).
rem Author:        Mai Tan Duc <ducmai.network@gmail.com>
rem Created:       2026-10-10
rem Version:       1.0.0
rem License:       MIT
rem ==============================================================================
rem Usage:         run.bat [options]
rem ==============================================================================

setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "ROOT_DIR=%SCRIPT_DIR%..\"
set "VENV_DIR=%ROOT_DIR%.venv"
set "VENV_PYTHON=%VENV_DIR%\Scripts\python.exe"

REM 1. Initialize config\settings.yaml and .env from examples if missing
if not exist "%ROOT_DIR%config\settings.yaml" (
    if exist "%ROOT_DIR%config\settings.yaml.example" (
        copy "%ROOT_DIR%config\settings.yaml.example" "%ROOT_DIR%config\settings.yaml" >nul
        echo Initialized config\settings.yaml from template.
    )
)

if not exist "%ROOT_DIR%.env" (
    if exist "%ROOT_DIR%.env.example" (
        copy "%ROOT_DIR%.env.example" "%ROOT_DIR%.env" >nul
        echo Initialized .env from template.
    )
)

REM 2. Load environment variables from .env if present
if exist "%ROOT_DIR%.env" (
    for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%ROOT_DIR%.env") do (
        set "ENV_KEY=%%A"
        set "ENV_VAL=%%B"
        if not "!ENV_KEY!"=="" (
            if defined ENV_VAL (
                if "!ENV_VAL:~0,1!"=="\"" if "!ENV_VAL:~-1!"=="\"" set "ENV_VAL=!ENV_VAL:~1,-1!"
                if "!ENV_VAL:~0,1!"=="'" if "!ENV_VAL:~-1!"=="'" set "ENV_VAL=!ENV_VAL:~1,-1!"
            )
            set "!ENV_KEY!=!ENV_VAL!"
        )
    )
)

REM 3. Check and bootstrap virtual environment if missing
if not exist "%VENV_PYTHON%" (
    echo Virtual environment not found in .venv. Initializing...

    where python >nul 2>nul
    if !ERRORLEVEL! neq 0 (
        echo Error: Python 3 is not installed or not found in PATH.
        exit /b 1
    )

    python -m venv "%VENV_DIR%"
    if !ERRORLEVEL! neq 0 (
        echo Error: Failed to create virtual environment.
        exit /b 1
    )

    if exist "%ROOT_DIR%requirements.txt" (
        echo Installing dependencies from requirements.txt...
        "%VENV_PYTHON%" -m pip install --quiet -r "%ROOT_DIR%requirements.txt"
        if !ERRORLEVEL! neq 0 (
            echo Error: Failed to install dependencies from requirements.txt.
            exit /b !ERRORLEVEL!
        )
    )
)

REM 4. Execute main.py with virtual environment python forwarding all arguments
"%VENV_PYTHON%" "%ROOT_DIR%main.py" %*
