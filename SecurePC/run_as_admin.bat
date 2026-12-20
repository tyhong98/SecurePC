@echo off
rem Run the security agent with administrator rights.
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Requesting administrator rights...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
where py >nul 2>&1
if %errorlevel%==0 (py -3 agent.py %*) else (python agent.py %*)
echo.
pause
