@echo off
rem ============================================================================
rem build-win64.bat -- Windows x64 one-click build (forwards to build-win64.ps1)
rem Double-click or run: scripts\build-win64.bat
rem ============================================================================
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-win64.ps1" %*
if errorlevel 1 exit /b 1
"%~dp0..\bin\rvsite-win64.exe" --help
exit /b 0
