@echo off
powershell.exe -NoProfile -NonInteractive -Command "Write-Output $env:LOGSENTRY_SSH_SECRET"
