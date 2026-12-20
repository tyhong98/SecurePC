@echo off
rem Command-line entry point: SecurePC scan ^| install ^| uninstall ^| status
"%~dp0python\python.exe" -E -s "%~dp0agent\agent.py" %*
