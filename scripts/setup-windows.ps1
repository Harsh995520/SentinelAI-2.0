# SentinelAI 2.0 Windows Setup Script
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "==> Setting up SentinelAI 2.0 in $Root" -ForegroundColor Cyan

if (-not (Test-Path "$Root\.env")) {
    Copy-Item "$Root\.env.example" "$Root\.env"
    Write-Host "Created .env from .env.example (edit it to add your LLM_API_KEY and LLM_MODEL)." -ForegroundColor Yellow
}

Write-Host "==> Creating Python virtual environment..." -ForegroundColor Cyan
Set-Location "$Root\backend"
if (-not (Test-Path ".venv")) {
    python -m venv .venv
}
& ".\.venv\Scripts\python.exe" -m pip install --upgrade pip
& ".\.venv\Scripts\pip.exe" install -r requirements.txt

Write-Host "==> Installing Frontend dependencies..." -ForegroundColor Cyan
Set-Location "$Root\frontend"
npm install

Write-Host "`nSetup complete!" -ForegroundColor Green
Write-Host "Run backend:  .\scripts\run-backend.ps1"
Write-Host "Run frontend: .\scripts\run-frontend.ps1"
