@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PYTHONPATH=%CD%\build\python"
set "PYTHONUTF8=1"
set "PY=.venv313\Scripts\python.exe"
if exist "%PY%" goto install
where py.exe >nul 2>nul
if errorlevel 1 (
    python -m venv .venv313
) else (
    py -3.13 -m venv .venv313
)
if errorlevel 1 exit /b 1
:install
"%PY%" -c "import sys,platform; sys.exit(0 if sys.version_info[:2]==(3,13) and platform.machine().upper()=='AMD64' and sys.maxsize>2**32 else 'Python 3.13 x64 required')" || exit /b 1
"%PY%" -m pip install --disable-pip-version-check --no-cache-dir --only-binary=:all: -r tools\model-requirements.txt || exit /b 1
"%PY%" -u -m ml.training.train --fetch --expanded %*
exit /b %errorlevel%
