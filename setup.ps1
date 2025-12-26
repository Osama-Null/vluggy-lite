# Vluggy Lite Setup Script for Windows
# Run: powershell -ExecutionPolicy Bypass -File setup.ps1

$ErrorActionPreference = "Stop"
$VluggyRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "=== Vluggy Lite Setup ===" -ForegroundColor Cyan

# 1. Check Docker
Write-Host "`n[1/5] Checking Docker..." -ForegroundColor Yellow
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "ERROR: Docker not found. Install Docker Desktop first." -ForegroundColor Red
    exit 1
}
Write-Host "Docker found!" -ForegroundColor Green

# 2. Create .env if missing
Write-Host "`n[2/5] Setting up environment..." -ForegroundColor Yellow
$envFile = Join-Path $VluggyRoot ".env"
if (-not (Test-Path $envFile)) {
    $apiKey = [guid]::NewGuid().ToString()
    @"
VLUGGY_API_KEY=$apiKey
SUPABASE_URL=
SUPABASE_KEY=
VLUGGY_HTTP_PORT=5001
DCIPHER_URL=http://vluggy-lite-dcipher:5600
"@ | Out-File -FilePath $envFile -Encoding UTF8
    Write-Host "Created .env with API key: $apiKey" -ForegroundColor Green
} else {
    Write-Host ".env already exists" -ForegroundColor Green
}

# 3. Create volumes directories
Write-Host "`n[3/5] Creating volume directories..." -ForegroundColor Yellow
$dirs = @("volumes/artifacts", "volumes/logs", "volumes/files", "volumes/libpostal", "volumes/amass")
foreach ($dir in $dirs) {
    $path = Join-Path $VluggyRoot $dir
    if (-not (Test-Path $path)) {
        New-Item -ItemType Directory -Path $path -Force | Out-Null
    }
}
Write-Host "Volume directories ready!" -ForegroundColor Green

# 4. Setup Python venv for mcp-shim
Write-Host "`n[4/5] Setting up mcp-shim Python environment..." -ForegroundColor Yellow
$shimDir = Join-Path $VluggyRoot "mcp-shim"
$venvDir = Join-Path $shimDir ".venv"

if (-not (Test-Path $venvDir)) {
    Push-Location $shimDir
    python -m venv .venv
    & ".venv\Scripts\pip.exe" install --upgrade pip
    & ".venv\Scripts\pip.exe" install mcp requests
    Pop-Location
    Write-Host "Python venv created!" -ForegroundColor Green
} else {
    Write-Host "Python venv already exists" -ForegroundColor Green
}

# 5. Generate Claude Desktop config
Write-Host "`n[5/5] Generating Claude Desktop config..." -ForegroundColor Yellow

# Read API key from .env
$envContent = Get-Content $envFile
$apiKey = ($envContent | Where-Object { $_ -match "^VLUGGY_API_KEY=" }) -replace "VLUGGY_API_KEY=", ""

$pythonPath = Join-Path $venvDir "Scripts\python.exe"
$serverPath = Join-Path $shimDir "server.py"
$volumePath = Join-Path $VluggyRoot "volumes\files"

$claudeConfig = @{
    mcpServers = @{
        "vluggy-lite-mcp" = @{
            command = $pythonPath
            args = @($serverPath)
            env = @{
                VLUGGY_HTTP_URL = "http://localhost:5001"
                PLANNER_URL = "http://localhost:5101"
                VLUGGY_API_KEY = $apiKey
                VLUGGY_VOLUME_DIR = $volumePath
            }
        }
    }
}

$configJson = $claudeConfig | ConvertTo-Json -Depth 4
$configPath = Join-Path $VluggyRoot "claude_desktop_config.json"
$configJson | Out-File -FilePath $configPath -Encoding UTF8

Write-Host "Generated: $configPath" -ForegroundColor Green

# Done
Write-Host "`n=== Setup Complete ===" -ForegroundColor Cyan
Write-Host @"

Next steps:
1. Start services:    docker-compose up --build -d
2. Copy Claude config to: $env:APPDATA\Claude\claude_desktop_config.json
   Or merge vluggy-lite-mcp section into your existing config
3. Restart Claude Desktop

Your API Key: $apiKey
"@ -ForegroundColor White
