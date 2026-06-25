@echo off
REM FedXAI-IDS Demo Server Startup Script (Batch)

setlocal enabledelayedexpansion

cls
echo.
echo ╔════════════════════════════════════════╗
echo ║   FedXAI-IDS Demo Server Startup      ║
echo ╚════════════════════════════════════════╝
echo.

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python is not installed or not in PATH
    echo Please install Python and add it to your system PATH
    pause
    exit /b 1
)

for /f "tokens=*" %%i in ('python --version') do set PYTHON_VER=%%i
echo ✅ Python found: %PYTHON_VER%

REM Install dependencies
echo.
echo 📦 Installing dependencies...
pip install -q -r requirements.txt
if errorlevel 1 (
    echo ❌ Failed to install dependencies
    pause
    exit /b 1
)
echo ✅ Dependencies installed

REM Start the server
echo.
echo 🚀 Starting Demo Server...
echo ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo.
echo 📍 Demo Server running at: http://127.0.0.1:5000
echo.
echo Available pages:
echo   • Home:              http://127.0.0.1:5000
echo   • Dashboard:         http://127.0.0.1:5000/pages/dashboard
echo   • Traffic Generator: http://127.0.0.1:5000/pages/traffic-gen
echo   • API Testing:       http://127.0.0.1:5000/pages/api-test
echo.
echo Press Ctrl+C to stop the server
echo ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo.

python app.py

pause
