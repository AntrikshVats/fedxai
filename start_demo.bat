@echo off
echo ===================================================
echo     TrustMesh Live Demonstration Launcher
echo ===================================================
echo.
echo [1/3] Starting FastAPI Backend (Port 8000)...
start "TrustMesh Backend" cmd /k "cd backend && python main.py"

echo [2/3] Starting React Frontend (Port 5173)...
start "TrustMesh Frontend" cmd /k "cd frontend && npm run dev"

echo [3/3] Starting Network Sniffer Agent...
echo Note: A User Account Control (UAC) prompt will appear because packet sniffing requires Administrator privileges.
powershell -Command "Start-Process cmd -ArgumentList '/c cd network_agent && title TrustMesh Network Agent && color 0A && echo Starting Sniffer... && python sniffer.py && pause' -Verb RunAs"

echo.
echo All services have been launched in separate windows!
echo - Frontend: http://localhost:5173
echo - Backend:  http://localhost:8000
echo - Agent:    Running in Administrator window
echo.
echo Press any key to exit this launcher window...
pause >nul
