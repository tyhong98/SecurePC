@echo off
title WinSecAgent status
"%~dp0python\python.exe" -E -s "%~dp0agent\agent.py" status
echo.
pause
