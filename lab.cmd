@echo off
rem SOC lab launcher for Windows (cmd or PowerShell):  .\lab <command>   e.g.  .\lab doctor
setlocal
set "ROOT=%~dp0"
set "PY=%ROOT%.venv\Scripts\python.exe"
if not exist "%PY%" (
  echo [lab] First run: creating the Python environment in .venv ...
  py -3.12 -m venv "%ROOT%.venv" 2>nul || python -m venv "%ROOT%.venv"
  "%PY%" -m pip install --quiet --upgrade pip
  "%PY%" -m pip install --quiet -r "%ROOT%requirements.txt"
)
set "PYTHONPATH=%ROOT%"
"%PY%" -m labctl %*
exit /b %ERRORLEVEL%
