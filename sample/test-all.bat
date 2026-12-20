@echo off
rem test-all.bat -- Windows cmd wrapper; the real logic is in test-all.ps1
rem   sample\test-all.bat
rem   sample\test-all.bat -Mode full
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0test-all.ps1" %*
exit /b %ERRORLEVEL%
