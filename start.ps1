# EdgeSentinel Zero-Touch Launcher for Windows (PowerShell)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Backend = Join-Path $Root "backend"
$Frontend = Join-Path $Root "frontend"
$EnvPath = Join-Path $Root ".env"

function New-RandomSecret([int]$Bytes = 36) {
    $buf = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($buf)
    return ([Convert]::ToBase64String($buf) -replace '\+','-' -replace '/','_' -replace '=','')
}

if (-not (Test-Path $EnvPath)) {
    Write-Host "[EdgeSentinel] Generating .env with CSPRNG secrets..." -ForegroundColor Cyan
    $envContent = @"
APP_ENV=development
APP_HOST=127.0.0.1
APP_PORT=8000
DATABASE_URL=sqlite:///./edgesentinel.db
STORAGE_BACKEND=sqlite
CLICKHOUSE_URL=
OPENSEARCH_URL=
JWT_SECRET=$(New-RandomSecret 48)
COLLECTOR_HMAC_SECRET=$(New-RandomSecret 48)
CSRF_SECRET=$(New-RandomSecret 48)
JWT_EXPIRE_MINUTES=60
COOKIE_SECURE=false
CORS_ORIGINS=http://127.0.0.1:3000,http://localhost:3000
MAX_PAYLOAD_BYTES=524288
RATE_LIMIT_PER_MINUTE=180
HMAC_MAX_SKEW_SECONDS=300
DEMO_ADMIN_PASSWORD=ES-Admin-$(New-RandomSecret 8)
DEMO_RESPONDER_PASSWORD=ES-Resp-$(New-RandomSecret 8)
DEMO_ANALYST_PASSWORD=ES-Anl-$(New-RandomSecret 8)
DEMO_AUDITOR_PASSWORD=ES-Aud-$(New-RandomSecret 8)
"@
    Set-Content -Path $EnvPath -Value $envContent -Encoding UTF8
}

$VenvPy = Join-Path $Backend ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    Write-Host "[EdgeSentinel] Creating Python virtual environment..." -ForegroundColor Cyan
    python -m venv --system-site-packages (Join-Path $Backend ".venv")
}
& $VenvPy -m pip install --quiet -r (Join-Path $Backend "requirements.txt")

if (-not (Test-Path (Join-Path $Frontend "node_modules"))) {
    Write-Host "[EdgeSentinel] Installing frontend dependencies..." -ForegroundColor Cyan
    Push-Location $Frontend
    npm install
    Pop-Location
}

foreach ($port in @(8000, 3000)) {
    $conns = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    foreach ($c in $conns) {
        Write-Host "[EdgeSentinel] Freeing port $port (PID $($c.OwningProcess))..." -ForegroundColor Yellow
        Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "[EdgeSentinel] Launching Backend on http://127.0.0.1:8000 ..." -ForegroundColor Green
Start-Process -FilePath $VenvPy -ArgumentList "-m","uvicorn","app.main:app","--host","127.0.0.1","--port","8000" -WorkingDirectory $Backend -WindowStyle Hidden

Write-Host "[EdgeSentinel] Launching Frontend on http://127.0.0.1:3000 ..." -ForegroundColor Green
Start-Process -FilePath "cmd.exe" -ArgumentList "/c","npm","run","start","--","-H","127.0.0.1","-p","3000" -WorkingDirectory $Frontend -WindowStyle Hidden

Write-Host "[EdgeSentinel] Ready! Open http://127.0.0.1:3000" -ForegroundColor Cyan
