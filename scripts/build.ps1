# Builds the UI, then a single logforge binary with the UI embedded.
#   powershell -File scripts/build.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location (Join-Path $root "web")
try {
    npm ci
    if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "UI build failed" }
} finally { Pop-Location }
Push-Location $root
try {
    go build -trimpath -tags embedui -o bin/logforge.exe ./cmd/logforge
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
    Write-Host "built bin/logforge.exe (UI embedded)"
} finally { Pop-Location }
