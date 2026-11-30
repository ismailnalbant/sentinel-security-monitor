$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root "backend"
$Frontend = Join-Path $Root "frontend"

if (-not (Test-Path (Join-Path $Backend ".venv\Scripts\Activate.ps1"))) {
    throw "Backend environment not found. Run .\scripts\setup.ps1 first."
}
if (-not (Test-Path (Join-Path $Backend ".env"))) {
    throw "backend/.env not found. Run .\scripts\setup.ps1 first."
}
if (-not (Test-Path (Join-Path $Frontend "node_modules"))) {
    throw "Frontend dependencies not found. Run .\scripts\setup.ps1 first."
}

$BackendCommand = "Set-Location '$Backend'; .\.venv\Scripts\Activate.ps1; uvicorn app.main:app --reload --host 127.0.0.1 --port 8000"
$FrontendCommand = "Set-Location '$Frontend'; Set-Item Env:VITE_API_URL 'http://127.0.0.1:8000/api/v1'; npm run dev -- --host 127.0.0.1"

Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoExit", "-ExecutionPolicy", "Bypass", "-Command", $BackendCommand)
Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoExit", "-ExecutionPolicy", "Bypass", "-Command", $FrontendCommand)

Write-Host "Sentinel processes started in separate PowerShell windows." -ForegroundColor Green
Write-Host "Dashboard: http://127.0.0.1:5173"
Write-Host "API docs:  http://127.0.0.1:8000/docs"
Write-Host "Close the two launched windows (or press Ctrl+C in each) to stop Sentinel."
