@REM Start the FedXAI-IDS Backend
@REM This script activates the virtual environment and starts the FastAPI server

cd backend
call .\venv\Scripts\activate.bat
echo.
echo ========================================
echo Starting FedXAI-IDS Backend Server
echo ========================================
echo.
echo API will be available at: http://localhost:8000
echo Swagger Docs at: http://localhost:8000/docs
echo.
echo Press Ctrl+C to stop the server
echo.
uvicorn main:app --reload --host 0.0.0.0 --port 8000
