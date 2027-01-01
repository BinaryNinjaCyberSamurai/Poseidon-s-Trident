@echo off
rem Start Poseidon's Trident with a double-click. All the work happens in start.py.
cd /d "%~dp0"
set TRIDENT_PYTHON=py
%TRIDENT_PYTHON% --version >nul 2>nul
if errorlevel 1 set TRIDENT_PYTHON=python
%TRIDENT_PYTHON% --version >nul 2>nul
if errorlevel 1 goto missing
%TRIDENT_PYTHON% start.py %*
goto end
:missing
echo Trident needs Python 3.12 or newer. Get it from https://www.python.org/downloads/
echo Then double-click this file again.
:end
echo.
pause
