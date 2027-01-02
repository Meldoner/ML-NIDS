@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PYTHONUTF8=1"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONPATH=%CD%\build\python"
set "OPENBLAS_NUM_THREADS=1"
set "MKL_NUM_THREADS=1"
set "OMP_NUM_THREADS=1"
set "PY=.venv313\Scripts\python.exe"
set "RUN=python"
where py.exe >nul 2>nul
if not errorlevel 1 set "RUN=py -3.13"
if exist "%PY%" set "RUN=%PY%"
%RUN% -c "import sys,platform,shutil; sys.exit(0 if sys.version_info[:2]==(3,13) and platform.machine().upper()=='AMD64' and sys.maxsize>2**32 and shutil.disk_usage('.').free>=16*2**30 else 'Python 3.13 x64 and 16 GiB free required (14 GiB reserve)')" || exit /b 1
if not exist "%PY%" (
    %RUN% -m venv .venv313
    if errorlevel 1 exit /b 1
)
if not exist "build\tmp" mkdir "build\tmp" || exit /b 1
set "TEMP=%CD%\build\tmp"
set "TMP=%TEMP%"
"%PY%" -m pip install --disable-pip-version-check --no-cache-dir --only-binary=:all: -r tools\model-requirements.txt grpcio==1.86.1 || exit /b 1
"%PY%" -m pip check || exit /b 1
"%PY%" -u -m ml.training.comparison %*
exit /b %errorlevel%
