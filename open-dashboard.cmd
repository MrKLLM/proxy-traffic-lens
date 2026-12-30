@echo off
setlocal
powershell -ExecutionPolicy Bypass -File "%~dp0scripts\start-background.ps1"
start "" "http://127.0.0.1:20129"
