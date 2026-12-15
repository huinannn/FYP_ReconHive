@echo off
REM ============================================================
REM run.bat — Open the ReconHive dashboard on Windows
REM   run.bat           start the dashboard
REM   (auto-reload is always on: the dashboard restarts by itself when a Python file changes)
REM   run.bat --train   retrain the ML model first, then start
REM   run.bat --demo         add demo data to the database (replaces old demo rows), then start
REM   run.bat --clear-demo   remove the demo data, then start
REM Live packet capture and the honeypot need Linux (AWS EC2): see README.md.
REM On Windows the dashboard opens, but no traffic comes in.
REM ============================================================
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"

set "PY="
if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"
if not defined PY py -3.13 -c "import sys" >nul 2>&1 && set "PY=py -3.13"
if not defined PY set "PY=python"

%PY% -c "import flask, sklearn, pandas, numpy, psutil, requests, rich" >nul 2>&1
if errorlevel 1 (
  echo [RUN] Missing Python packages. Install them with:
  echo         %PY% -m pip install -r requirements.txt
  exit /b 1
)

if "%~1"=="--train" goto train
if not exist "src\detect\ml_classifier\models\classifier.pkl" echo [RUN] No ML model found: run "run.bat --train" once to create it.
goto start

:train
echo [RUN] Training ML model...
%PY% src\detect\ml_classifier\train_model.py || exit /b 1

:start
if "%~1"=="--demo" (
  echo [RUN] Adding demo data...
  %PY% src\database\demo_data.py || exit /b 1
)
if "%~1"=="--clear-demo" %PY% src\database\demo_data.py --clear || exit /b 1
%PY% src\app.py --reload %*
