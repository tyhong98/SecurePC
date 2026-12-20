@echo off
rem Command-line entry point: WinSecAgent scan ^| install ^| uninstall ^| status
"%~dp0python\python.exe" -E -s "%~dp0agent\agent.py" %*
