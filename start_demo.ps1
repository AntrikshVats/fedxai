Write-Host "===================================================" -ForegroundColor Cyan
Write-Host "    TrustMesh Live Demonstration Launcher" -ForegroundColor Cyan
Write-Host "===================================================" -ForegroundColor Cyan
Write-Host ""

$baseDir = $PSScriptRoot

# 1. Start Backend
Write-Host "[1/3] Starting FastAPI Backend (Port 8000)..." -ForegroundColor Yellow
Start-Process -FilePath "powershell.exe" -ArgumentList "-NoExit", "-Command", "cd `"$baseDir\backend`"; .\venv\Scripts\pip.exe install -r requirements.txt; .\venv\Scripts\python.exe main.py" -WindowStyle Normal

# 2. Start Frontend
Write-Host "[2/3] Starting React Frontend (Port 5173)..." -ForegroundColor Yellow
Start-Process -FilePath "powershell.exe" -ArgumentList "-NoExit", "-Command", "cd `"$baseDir\frontend`"; npm run dev" -WindowStyle Normal

# 3. Start Agent (as Admin)
Write-Host "[3/3] Starting Network Sniffer Agent..." -ForegroundColor Yellow
Write-Host "Note: A User Account Control (UAC) prompt will appear because packet sniffing requires Administrator privileges." -ForegroundColor Gray
Start-Process -FilePath "cmd.exe" -ArgumentList "/k", "cd /d `"$baseDir\network_agent`" & title TrustMesh Network Agent & color 0A & venv\Scripts\pip.exe install -r requirements.txt & echo Starting Sniffer... & venv\Scripts\python.exe sniffer.py" -Verb RunAs

Write-Host ""
Write-Host "All services have been launched in separate windows!" -ForegroundColor Green
Write-Host "- Frontend: http://localhost:5173" -ForegroundColor White
Write-Host "- Backend:  http://localhost:8000" -ForegroundColor White
Write-Host "- Agent:    Running in Administrator window" -ForegroundColor White
Write-Host ""
Read-Host -Prompt "Press Enter to exit this launcher window"
