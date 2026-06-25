#!/usr/bin/env pwsh

# FedXAI-IDS Demo Server Startup Script (PowerShell)

Write-Host "`n" -ForegroundColor Green
Write-Host "╔════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║   FedXAI-IDS Demo Server Startup      ║" -ForegroundColor Cyan
Write-Host "╚════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

# Check if Python is installed
$pythonCheck = python --version 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Python is not installed or not in PATH" -ForegroundColor Red
    Write-Host "Please install Python and add it to your system PATH" -ForegroundColor Yellow
    exit 1
}

Write-Host "✅ Python found: $pythonCheck" -ForegroundColor Green

# Install dependencies
Write-Host "`n📦 Installing dependencies..." -ForegroundColor Yellow
pip install -q -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Failed to install dependencies" -ForegroundColor Red
    exit 1
}
Write-Host "✅ Dependencies installed" -ForegroundColor Green

# Start the server
Write-Host "`n🚀 Starting Demo Server..." -ForegroundColor Cyan
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Cyan
Write-Host ""
Write-Host "📍 Demo Server running at: http://127.0.0.1:5000" -ForegroundColor Green
Write-Host ""
Write-Host "Available pages:" -ForegroundColor Cyan
Write-Host "  • Home:              http://127.0.0.1:5000" -ForegroundColor White
Write-Host "  • Dashboard:         http://127.0.0.1:5000/pages/dashboard" -ForegroundColor White
Write-Host "  • Traffic Generator: http://127.0.0.1:5000/pages/traffic-gen" -ForegroundColor White
Write-Host "  • API Testing:       http://127.0.0.1:5000/pages/api-test" -ForegroundColor White
Write-Host ""
Write-Host "Press Ctrl+C to stop the server" -ForegroundColor Yellow
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Cyan
Write-Host ""

python app.py
