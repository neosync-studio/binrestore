@echo off
chcp 65001 >nul
set "PYTHONIOENCODING=utf-8"
if exist "%~dp0.venv\Scripts\binrestore.exe" goto exe
if exist "%~dp0.venv\Scripts\python.exe" goto venv
python -c "import binrestore.cli" >nul 2>nul
if errorlevel 1 goto missing
python -m binrestore %*
exit /b %errorlevel%
:venv
"%~dp0.venv\Scripts\python.exe" -m binrestore %*
exit /b %errorlevel%
:exe
"%~dp0.venv\Scripts\binrestore.exe" %*
exit /b %errorlevel%
:missing
echo binrestore: no local .venv and python cannot import binrestore.cli 1>&2
echo install it with: python -m pip install binrestore 1>&2
exit /b 1
