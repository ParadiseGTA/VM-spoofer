@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "G:\VM HWID\guest\hwspoof\driver"
cl /nologo /c /O1 /GS- /kernel /D_AMD64_ /DAMD64 /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.28000.0\km" /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.28000.0\shared" /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.28000.0\ucrt" /Fo"bin\x64\Release\hwsmbios.obj" hwsmbios.c
if errorlevel 1 exit /b 1
link /nologo /LIBPATH:"C:\\Program Files (x86)\\Windows Kits\\10\\Lib\\10.0.28000.0\\km\\x64" /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /OUT:"bin\x64\Release\hwsmbios.sys" "bin\x64\Release\hwsmbios.obj" ntoskrnl.lib hal.lib BufferOverflowK.lib
if errorlevel 1 exit /b 1
exit /b 0