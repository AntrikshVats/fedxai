# Start the FedXAI-IDS Backend
# This script activates the virtual environment and starts the FastAPI server

Push-Location backend
.\venv\Scripts\Activate.ps1

Write-Host ""
Write-Host "========================================"
Write-Host "Starting FedXAI-IDS Backend Server"
Write-Host "========================================"
Write-Host ""
Write-Host "API will be available at: http://localhost:8000"
Write-Host "Swagger Docs at: http://localhost:8000/docs"
Write-Host ""
Write-Host "Press Ctrl+C to stop the server"
Write-Host ""

uvicorn main:app --reload --host 0.0.0.0 --port 8000
