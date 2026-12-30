param(
    [int]$Port = 20129
)

$ErrorActionPreference = "Stop"
$AppDir = Split-Path -Parent $PSScriptRoot
$StartupDir = [Environment]::GetFolderPath("Startup")
$ShortcutPath = Join-Path $StartupDir "ProxyTrafficLens.lnk"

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
$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut($ShortcutPath)
$sc.TargetPath = $pythonw
$sc.Arguments = "-X utf8 `"$collector`" --web --port $Port"
$sc.WorkingDirectory = $AppDir
$sc.WindowStyle = 7
$sc.Description = "Proxy Traffic Lens background collector and local dashboard"
$sc.Save()

Write-Host "[OK] Installed Windows Startup shortcut: $ShortcutPath" -ForegroundColor Green
