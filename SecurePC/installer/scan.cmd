@echo off
rem Run a security scan now (asks for administrator rights). The window closes when done.
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
title WinSecAgent
"%~dp0python\python.exe" -E -s "%~dp0agent\agent.py" scan
if errorlevel 1 (
  echo.
  echo Scan failed. See C:\ProgramData\WinSecAgent\agent.log
  pause
) else (
  timeout /t 3 /nobreak >nul
)
