#Requires -Version 5.1
<#
.SYNOPSIS
    Start logforge and open it in the browser.
.DESCRIPTION
    Builds bin\logforge.exe when it is missing or older than the source, then
    runs it in this window. Close the window to stop logforge.
#>
$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
Set-Location $Root
$server = $null

function Write-Step([string]$msg) { Write-Host "  >> $msg" -ForegroundColor Cyan }
function Write-Ok([string]$msg)   { Write-Host "  OK $msg" -ForegroundColor Green }
function Write-Note([string]$msg) { Write-Host "  !! $msg" -ForegroundColor Yellow }

# Same precedence as logforge: process environment, then .env, then default.
function Get-Setting([string]$name, [string]$default) {
    $v = [Environment]::GetEnvironmentVariable($name)
    if (-not $v -and (Test-Path .env)) {
        $m = Select-String -Path .env -Pattern "^\s*$name=([^#]*)" | Select-Object -First 1
        if ($m) { $v = $m.Matches[0].Groups[1].Value.Trim().Trim('"', "'") }
    }
    if ($v) { $v } else { $default }
}

function Test-Http([string]$url) {
    try { $null = Invoke-WebRequest $url -UseBasicParsing -TimeoutSec 2; $true }
    catch { $null -ne $_.Exception.Response }
}

function Test-Logforge([string]$url) {
    try { (Invoke-RestMethod "$url/api/health" -TimeoutSec 2).status -eq "ok" } catch { $false }
}

try {
    $url = "http://" + (Get-Setting "LOGFORGE_ADDR" "127.0.0.1:8787")
    Write-Host "`n  logforge`n  --------`n"

    if (Test-Logforge $url) {
        Write-Ok "Already running - opening $url"
        Start-Process $url
        Start-Sleep -Seconds 2
        exit 0
    }

    if (-not (Test-Path .env)) {
        Copy-Item .env.example .env
        Write-Note "Created .env from .env.example. Check its settings."
    }
    if ((Get-Setting "LOGFORGE_PROVIDER" "anthropic") -eq "deepseek" -and -not (Get-Setting "DEEPSEEK_API_KEY" "")) {
        throw "DEEPSEEK_API_KEY is not set. Add it as a Windows user environment variable."
    }

    $exe = Join-Path $Root "bin\logforge.exe"
    $sources = "cmd", "internal", "web\src", "web\public", "web\index.html", "web\package-lock.json", "web\embed_ui.go", "go.mod"
    $newest = Get-ChildItem $sources -Recurse -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not (Test-Path $exe) -or (Get-Item $exe).LastWriteTime -lt $newest.LastWriteTime) {
        Write-Step "Building (the source changed since the last build)..."
        & powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
        if ($LASTEXITCODE -ne 0) { throw "build failed" }
    }
    Write-Ok "Build is up to date."

    $fp = Get-Setting "FP_BASE_URL" "http://127.0.0.1:8000"
    if (Test-Http "$fp/docs") { Write-Ok "fried-plantains is up at $fp" }
    else { Write-Note "fried-plantains is not running at $fp. Start it, then press the refresh arrow in logforge." }

    $server = Start-Process $exe -WorkingDirectory $Root -NoNewWindow -PassThru
    $null = $server.Handle # keeps ExitCode readable
    $deadline = (Get-Date).AddSeconds(20)
    while (-not (Test-Logforge $url)) {
        if ($server.HasExited) { throw "logforge stopped while starting; see the message above." }
        if ((Get-Date) -gt $deadline) { throw "logforge did not answer at $url within 20 s." }
        Start-Sleep -Milliseconds 300
    }
    Start-Process $url
    Write-Ok "Running at $url. Close this window to stop it."
    $server.WaitForExit()
    if ($server.ExitCode -ne 0) { throw "logforge exited with code $($server.ExitCode)." }
} catch {
    Write-Host "`n  !! $($_.Exception.Message)`n" -ForegroundColor Red
    if ($server -and -not $server.HasExited) { $server.Kill() }
    Read-Host "  Press Enter to close"
    exit 1
}
