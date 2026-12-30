$ErrorActionPreference = "Stop"
$AppDir = Split-Path -Parent $PSScriptRoot
$PidFile = Join-Path $AppDir "data\collector.pid"

if (-not (Test-Path $PidFile)) {
    Write-Host "No PID file found. Nothing to stop."
    exit 0
}

$pidText = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
if ($pidText -match '^\d+$') {
    $proc = Get-Process -Id ([int]$pidText) -ErrorAction SilentlyContinue
    if ($proc) {
        Stop-Process -Id $proc.Id -Force
        Write-Host "[OK] Stopped Proxy Traffic Lens (PID $($proc.Id))." -ForegroundColor Green
    } else {
        Write-Host "Process PID $pidText is not running."
    }
}

Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
