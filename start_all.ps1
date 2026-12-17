# CyberSentinel — One-click startup script (Backend + Frontend)
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "Starting CyberSentinel Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root'; python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"

Write-Host "Starting CyberSentinel Frontend on http://localhost:5173 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\frontend'; npm.cmd run dev"

Write-Host "Open http://localhost:5173 in your browser. Swagger: http://127.0.0.1:8000/docs" -ForegroundColor Green
