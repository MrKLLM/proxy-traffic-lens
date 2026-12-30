$ErrorActionPreference = "Stop"
$StartupDir = [Environment]::GetFolderPath("Startup")
$ShortcutPath = Join-Path $StartupDir "ProxyTrafficLens.lnk"

if (Test-Path $ShortcutPath) {
    Remove-Item $ShortcutPath -Force
    Write-Host "[OK] Removed Windows Startup shortcut: $ShortcutPath" -ForegroundColor Green
} else {
    Write-Host "Startup shortcut not found."
}
