$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root "backend"
$Frontend = Join-Path $Root "frontend"

Push-Location $Backend
try {
    if (-not (Test-Path ".venv\Scripts\Activate.ps1")) { throw "Run .\scripts\setup.ps1 first." }
    & ".\.venv\Scripts\ruff.exe" check app tests
    if ($LASTEXITCODE -ne 0) { throw "Ruff checks failed." }
    & ".\.venv\Scripts\alembic.exe" upgrade head
    if ($LASTEXITCODE -ne 0) { throw "Alembic migration check failed." }
    & ".\.venv\Scripts\pytest.exe" -q
    if ($LASTEXITCODE -ne 0) { throw "Backend tests failed." }
    & ".\.venv\Scripts\bandit.exe" -q -r app
    if ($LASTEXITCODE -ne 0) { throw "Bandit security scan failed." }
    & ".\.venv\Scripts\pip-audit.exe" --skip-editable
    if ($LASTEXITCODE -ne 0) { throw "Dependency vulnerability audit failed." }
}
finally { Pop-Location }

Push-Location $Frontend
try {
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend production build failed." }
}
finally { Pop-Location }

Write-Host "All local quality checks passed." -ForegroundColor Green
