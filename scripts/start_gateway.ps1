$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $projectRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $python)) {
    throw "Virtual environment not found. See docs/INSTALLATION.md."
}

Set-Location -LiteralPath $projectRoot
& $python -m uvicorn gateway.api.main:app --host 127.0.0.1 --port 8000
