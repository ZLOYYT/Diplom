@echo off
title Finance Tracker
color 0A

echo ========================================
echo    Finance Tracker - Start
echo ========================================
echo.

cd /d %~dp0

if not exist "python\python.exe" (
    echo ERROR: Python not found in python folder
    pause
    exit /b 1
)

echo [1/3] Installing dependencies...
python\python.exe -m pip install -r requirements.txt --quiet

echo [2/3] Starting server...
echo.
echo ========================================
echo    Server starting...
echo    Open in browser: http://127.0.0.1:8000
echo    Press Ctrl+C to stop
echo ========================================
echo.

python\python.exe main.py

pause