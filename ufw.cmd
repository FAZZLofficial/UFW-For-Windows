@echo off
rem UFW for Windows Server 1.1.1 - command wrapper. Passes all arguments and the exit code through.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0ufw.ps1" %*
exit /b %ERRORLEVEL%
