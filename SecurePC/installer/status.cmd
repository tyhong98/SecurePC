@echo off
title SecurePC status
"%~dp0python\python.exe" -E -s "%~dp0agent\agent.py" status
echo.
pause
