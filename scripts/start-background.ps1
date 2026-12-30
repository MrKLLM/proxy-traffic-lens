param(
    [int]$Port = 20129
)

$ErrorActionPreference = "Stop"
$AppDir = Split-Path -Parent $PSScriptRoot
$PidFile = Join-Path $AppDir "data\collector.pid"
$Url = "http://127.0.0.1:$Port"

if (Test-Path $PidFile) {
    $existingPid = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
    if ($existingPid -match '^\d+$') {
        $proc = Get-Process -Id ([int]$existingPid) -ErrorAction SilentlyContinue
        if ($proc) {
            Write-Host "[OK] Proxy Traffic Lens is already running (PID $existingPid)." -ForegroundColor Green
            Write-Host "Dashboard: $Url"
            exit 0
        }
    }
}

$pythonw = (Get-Command pythonw.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (-not $pythonw) {
    $python = (Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $python) {
        throw "pythonw.exe / python.exe not found in PATH."
    }
    $candidate = Join-Path (Split-Path $python -Parent) "pythonw.exe"
    $pythonw = if (Test-Path $candidate) { $candidate } else { $python }
}

$collector = Join-Path $AppDir "collector.py"
$proc = Start-Process -FilePath $pythonw -ArgumentList "-X", "utf8", "`"$collector`"", "--web", "--port", "$Port" -WorkingDirectory $AppDir -PassThru -WindowStyle Hidden

$ready = $false
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 250
    try {
        $resp = Invoke-RestMethod -Uri "$Url/api/status" -TimeoutSec 2
        if ($null -ne $resp.today) {
            $ready = $true
            break
        }
    } catch {
        # Waiting for server
    }
}

if ($ready) {
    Write-Host "[OK] Started Proxy Traffic Lens (PID $($proc.Id))." -ForegroundColor Green
    Write-Host "Dashboard: $Url"
} else {
    Write-Host "[WARN] Launched PID $($proc.Id), waiting for HTTP readiness. Check data\collector.log." -ForegroundColor Yellow
}
