@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ============================================
echo  kin1 visuals - build script
echo ============================================

if not exist "kin1_visuals.py" (
    echo [!] kin1_visuals.py not found in %cd%
    pause
    exit /b 1
)
if not exist "make_icon.py" (
    echo [!] make_icon.py not found in %cd%
    pause
    exit /b 1
)
if not exist "kin1_relay.exe" (
    echo [!] kin1_relay.exe not found - required for embedded relay
    pause
    exit /b 1
)
if not exist "kin1_relay.json" (
    echo [!] kin1_relay.json not found - required for embedded relay
    pause
    exit /b 1
)

where python >nul 2>nul
if errorlevel 1 (
    echo [!] python not found in PATH
    pause
    exit /b 1
)

echo [1/3] installing pyinstaller...
python -m pip install --upgrade --quiet pyinstaller
if errorlevel 1 (
    echo [!] pip install pyinstaller failed
    pause
    exit /b 1
)

echo [2/3] generating icon...
python make_icon.py
if errorlevel 1 (
    echo [!] icon generation failed
    pause
    exit /b 1
)
if not exist "kin1.ico" (
    echo [!] kin1.ico not created
    pause
    exit /b 1
)

echo [3/3] building exe...
python -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name kin1_visuals --icon kin1.ico ^
    --add-data "kin1_relay.exe;." --add-data "kin1_relay.json;." kin1_visuals.py
if errorlevel 1 (
    echo [!] pyinstaller failed
    pause
    exit /b 1
)

echo.
echo [+] done: %cd%\dist\kin1_visuals.exe
pause