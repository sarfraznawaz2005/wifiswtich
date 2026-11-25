@echo off
cd /d "%~dp0"
windres app.rc -O coff -o app.res || exit /b 1
gcc -O2 -s -Wall -municode -mwindows -o WifiSwitch.exe wifiswitch.c app.res -lwinhttp -lwlanapi -lcrypt32 || exit /b 1
del app.res
echo Built WifiSwitch.exe
