@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "%~dp0kin1_relay.exe" (
  "%~dp0kin1_relay.exe" %*
) else (
  python kin1_relay.py %*
)
echo.
pause
