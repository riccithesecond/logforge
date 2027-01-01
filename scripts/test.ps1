# Runs every check: go vet, Go tests, TypeScript, Vitest, and dependency audits.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    go vet ./...;            if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
    go test ./...;           if ($LASTEXITCODE -ne 0) { throw "go test failed" }
    if (Get-Command govulncheck -ErrorAction SilentlyContinue) { govulncheck ./... }
    else { Write-Host "govulncheck not installed: go install golang.org/x/vuln/cmd/govulncheck@latest" }
    Push-Location web
    try {
        npm run typecheck;   if ($LASTEXITCODE -ne 0) { throw "typecheck failed" }
        npm test;            if ($LASTEXITCODE -ne 0) { throw "vitest failed" }
        npm audit
    } finally { Pop-Location }
} finally { Pop-Location }
