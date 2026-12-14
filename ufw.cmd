@echo off
rem UFW for Windows - passes all arguments and the exit code through.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0ufw.ps1" %* & call exit /b %%ERRORLEVEL%%
