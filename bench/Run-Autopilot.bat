@echo off
setlocal
cd /d "%~dp0"

rem one click inside the clean vm. elevates itself, survives its own reboots,
rem writes REPORT-<hostname>.txt next to this file (the shared folder).

if not exist "Autopilot.ps1" (
  echo Autopilot.ps1 is not next to this bat.
  pause
  exit /b 1
)

echo HWSpoof autopilot
echo   - test signing  (reboot only if it was off)
echo   - driver install and start, disk stack untouched
echo   - attach at runtime, apply, scan, report
echo.
echo nothing is written to the disk class, so a bad attach costs a reboot.
echo.
pause

powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"%~dp0Autopilot.ps1\"','-Phase','auto'"

echo.
echo started in an elevated window. when it finishes, look for REPORT-*.txt here.
pause
