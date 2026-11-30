$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root "backend"
$Frontend = Join-Path $Root "frontend"

Write-Host "Sentinel local setup" -ForegroundColor Cyan

if (-not (Get-Command py -ErrorAction SilentlyContinue)) {
    throw "Python Launcher (py) not found. Install Python 3.12 and enable the Python Launcher."
}
if (-not (Get-Command node -ErrorAction SilentlyContinue) -or -not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw "Node.js 22.12+ and npm are required. Install the current Node.js LTS release."
}
$NodeVersion = [version](node -p "process.versions.node")
if ($NodeVersion -lt [version]"22.12.0") {
    throw "Node.js 22.12.0 or newer is required by the Vite toolchain. Detected version: $NodeVersion"
}

Push-Location $Backend
try {
    if (-not (Test-Path ".venv")) {
        py -3.12 -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw "Python virtual environment creation failed." }
    }
    & ".\.venv\Scripts\python.exe" -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed." }
    & ".\.venv\Scripts\pip.exe" install -e ".[dev]"
    if ($LASTEXITCODE -ne 0) { throw "Backend dependency installation failed." }

    $EnvFile = Join-Path $Backend ".env"
    if (-not (Test-Path $EnvFile)) {
        $SecurePassword = Read-Host "Choose a bootstrap administrator password (minimum 12 characters)" -AsSecureString
        $PasswordPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecurePassword)
        try { $AdminPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($PasswordPtr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($PasswordPtr) }
        if ($AdminPassword.Length -lt 12) { throw "Administrator password must contain at least 12 characters." }

        $JwtSecret = & ".\.venv\Scripts\python.exe" -c "import secrets; print(secrets.token_urlsafe(48))"
        $PasswordForEnv = ConvertTo-Json -InputObject $AdminPassword -Compress
        $EnvContent = @"
ENVIRONMENT=development
DATABASE_URL=sqlite:///./sentinel.db
JWT_SECRET=$JwtSecret
ACCESS_TOKEN_MINUTES=30
CORS_ORIGINS=http://127.0.0.1:5173,http://localhost:5173
BOOTSTRAP_ADMIN_EMAIL=admin@sentinel.local
BOOTSTRAP_ADMIN_PASSWORD=$PasswordForEnv
"@
        [System.IO.File]::WriteAllText($EnvFile, $EnvContent, [System.Text.UTF8Encoding]::new($false))
        $AdminPassword = $null
        Write-Host "Created backend/.env with a generated signing secret and your local admin password." -ForegroundColor Green
    } else {
        Write-Host "Existing backend/.env preserved." -ForegroundColor Yellow
    }

    & ".\.venv\Scripts\alembic.exe" upgrade head
    if ($LASTEXITCODE -ne 0) { throw "Database migration failed." }
}
finally { Pop-Location }

Push-Location $Frontend
try {
    npm install
    if ($LASTEXITCODE -ne 0) { throw "Frontend dependency installation failed." }
}
finally { Pop-Location }

Write-Host ""
Write-Host "Setup complete." -ForegroundColor Green
Write-Host "Start Sentinel with: .\scripts\start.ps1"
Write-Host "Administrator email: admin@sentinel.local"
Write-Host "Administrator password: the one you entered during setup"
