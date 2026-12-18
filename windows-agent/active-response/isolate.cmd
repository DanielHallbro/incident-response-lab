@echo off
REM Wazuh active-response wrapper: passes the AR JSON (stdin) to PowerShell via -File.
powershell.exe -ExecutionPolicy Bypass -NoProfile -File "C:\Program Files (x86)\ossec-agent\active-response\bin\isolate.ps1"
