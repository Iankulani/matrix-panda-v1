@echo off
REM install.bat — bootstrap Python project on Windows CMD
setlocal

set PYTHON_BIN=python
set VENV_DIR=.venv

echo ==^> Checking Python
%PYTHON_BIN% --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python not found in PATH. Install Python 3.10+ first.
    exit /b 1
)

echo ==^> Creating virtual environment in %VENV_DIR%
%PYTHON_BIN% -m venv %VENV_DIR%
if errorlevel 1 exit /b 1

echo ==^> Upgrading pip
call %VENV_DIR%\Scripts\python.exe -m pip install --upgrade pip
if errorlevel 1 exit /b 1

echo ==^> Installing requirements
call %VENV_DIR%\Scripts\pip.exe install -r requirements.txt
if errorlevel 1 exit /b 1

echo ==^> Done. Activate with: %VENV_DIR%\Scripts\activate.bat
endlocal
