@echo off
setlocal
cd /d "%~dp0"
if not exist "VMHWID.ps1" (
  echo VMHWID.ps1 missing next to this bat.
  pause
  exit /b 1
)
if "%~1"=="" (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0VMHWID.ps1"
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0VMHWID.ps1" -Vmx "%~1"
)
if errorlevel 1 pause
