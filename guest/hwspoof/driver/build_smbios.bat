@echo off
setlocal
cd /d "%~dp0"
set "KITROOT=C:\Program Files (x86)\Windows Kits\10"
set "KITVER="
for /f "delims=" %%d in ('dir /b /ad "%KITROOT%\Include\10.*" 2^>nul') do if exist "%KITROOT%\Include\%%d\km\ntddk.h" set "KITVER=%%d"
if not defined KITVER exit /b 1
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if not exist "bin\x64\Release" mkdir "bin\x64\Release"
cl /nologo /c /kernel /GS- /W4 /O2 /D_AMD64_ /DAMD64 /D_WIN64 /DWINNT=0x0A00 /I"%KITROOT%\Include\%KITVER%\km" /I"%KITROOT%\Include\%KITVER%\shared" /I"%KITROOT%\Include\%KITVER%\ucrt" /Fo:"bin\x64\Release\hwsmbios.obj" hwsmbios.c
if errorlevel 1 exit /b 1
link /nologo /DRIVER /SUBSYSTEM:NATIVE /MACHINE:X64 /ENTRY:DriverEntry /OUT:"bin\x64\Release\hwsmbios.sys" /LIBPATH:"%KITROOT%\Lib\%KITVER%\km\x64" "bin\x64\Release\hwsmbios.obj" ntoskrnl.lib hal.lib BufferOverflowK.lib
if errorlevel 1 exit /b 1
dir /b "bin\x64\Release\hwsmbios.sys" >nul
exit /b 0