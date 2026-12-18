@echo off
REM Wazuh active-response wrapper. Windows won't run a .ps1 as an AR directly,
REM so this passes the AR JSON (on stdin) straight to PowerShell via -File.
powershell.exe -ExecutionPolicy Bypass -NoProfile -File "C:\Program Files (x86)\ossec-agent\active-response\bin\yara.ps1"
