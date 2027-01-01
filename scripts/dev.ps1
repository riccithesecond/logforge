# Development: Go API on 127.0.0.1:8787 and Vite (hot reload) on :5173.
# Open http://localhost:5173. Ctrl+C stops Vite; the API job is stopped with it.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
# The Vite proxy forwards with changeOrigin, but the browser's Origin header is
# the dev server's, so the API must allow it explicitly.
$env:LOGFORGE_ALLOWED_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
$api = Start-Job -ScriptBlock {
    param($r, $origins)
    Set-Location $r
    $env:LOGFORGE_ALLOWED_ORIGINS = $origins
    go run ./cmd/logforge 2>&1
} -ArgumentList $root, $env:LOGFORGE_ALLOWED_ORIGINS
try {
    Push-Location (Join-Path $root "web")
    npm run dev
} finally {
    Pop-Location
    Stop-Job $api -ErrorAction SilentlyContinue
    Receive-Job $api -ErrorAction SilentlyContinue | Select-Object -Last 20
    Remove-Job $api -Force -ErrorAction SilentlyContinue
}
