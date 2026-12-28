@echo off
setlocal enabledelayedexpansion
title KIN1 Visuals - Setup.exe Builder
cd /d "%~dp0"

set "APP_NAME=KIN1 Visuals"
set "APP_VERSION=0.8.1"
set "APP_PY=kin1_visuals.py"
set "APP_EXE=kin1_visuals.exe"

echo.
echo  ==================================================
echo   KIN1 Visuals - Setup.exe Builder
echo  ==================================================
echo.

if not exist "%APP_PY%" (
    echo [ERROR] %APP_PY% not found next to build_setup.bat
    pause
    exit /b 1
)

rem ---------- 1. Python ----------
set "PY="
for %%P in (py python python3) do (
    if not defined PY (
        where %%P >nul 2>nul
        if not errorlevel 1 (
            %%P -c "import sys" >nul 2>nul
            if not errorlevel 1 set "PY=%%P"
        )
    )
)
if not defined PY (
    echo [ERROR] Python 3.10+ not found in PATH
    echo Install from https://www.python.org/downloads/
    pause
    exit /b 1
)
echo [1/5] Python OK

rem ---------- 2. pip deps ----------
echo [2/5] Installing PyQt6 + PyInstaller...
%PY% -m pip install --upgrade --quiet pip
%PY% -m pip install --upgrade --quiet PyQt6 pyinstaller
if errorlevel 1 (
    echo [ERROR] pip install failed
    pause
    exit /b 1
)

rem ---------- 3. icon ----------
echo [3/5] Preparing icon...
set "ICON_ARG="
if exist "make_icon.py" (
    %PY% make_icon.py kin1.ico >nul 2>nul
)
if exist "kin1.ico" set "ICON_ARG=--icon kin1.ico"

rem ---------- 4. PyInstaller ----------
echo [4/5] Building application exe...
if exist "build" rmdir /S /Q "build" >nul 2>nul
if exist "dist"  rmdir /S /Q "dist"  >nul 2>nul

%PY% -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name kin1_visuals %ICON_ARG% --add-data "kin1_relay.exe;." ^
    --add-data "kin1_relay.json;." "%APP_PY%"
if not exist "dist\kin1_visuals.exe" (
    echo [ERROR] PyInstaller failed: dist\kin1_visuals.exe missing
    pause
    exit /b 1
)

rem ---------- 5. Inno Setup ----------
echo [5/5] Building installer (Inno Setup)...
set "ISCC="
if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC (
    where iscc >nul 2>nul
    if not errorlevel 1 set "ISCC=iscc"
)

if not defined ISCC (
    echo Inno Setup not found, trying winget install...
    winget install -e --id JRSoftware.InnoSetup ^
        --accept-source-agreements --accept-package-agreements --silent
    if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
    if not defined ISCC if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
    if not defined ISCC if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
)

if not defined ISCC (
    echo [ERROR] Inno Setup compiler ^(ISCC.exe^) not found.
    echo Install manually: https://jrsoftware.org/isdl.php
    echo Then re-run this script.
    pause
    exit /b 1
)

set "ICONLINE="
if exist "kin1.ico" set "ICONLINE=SetupIconFile=kin1.ico"

rem ---------- generate setup.iss ----------
(
    echo [Setup]
    echo AppId={{8B7F2C9A-4D3B-4E1A-9F5E-7A1B2C3D4E5F}
    echo AppName=%APP_NAME%
    echo AppVersion=%APP_VERSION%
    echo AppPublisher=KIN1
    echo AppPublisherURL=https://t.me/erafox
    echo DefaultDirName={autopf}\%APP_NAME%
    echo DefaultGroupName=%APP_NAME%
    echo DisableProgramGroupPage=yes
    echo OutputBaseFilename=KIN1 Visuals Setup
    echo OutputDir=dist
    echo Compression=lzma2/ultra64
    echo SolidCompression=yes
    echo WizardStyle=modern
    echo PrivilegesRequired=lowest
    echo PrivilegesRequiredOverridesAllowed=dialog
    echo UninstallDisplayIcon={app}\%APP_EXE%
    echo %ICONLINE%
    echo.
    echo [Languages]
    echo Name: "english"; MessagesFile: "compiler:Default.isl"
    echo Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
    echo.
    echo [Tasks]
    echo Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"
    echo.
    echo [Files]
    echo Source: "dist\%APP_EXE%"; DestDir: "{app}"; Flags: ignoreversion
    echo Source: "kin1.ico"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
    echo.
    echo [Icons]
    echo Name: "{group}\%APP_NAME%"; Filename: "{app}\%APP_EXE%"
    echo Name: "{group}\Uninstall %APP_NAME%"; Filename: "{uninstallexe}"
    echo Name: "{autodesktop}\%APP_NAME%"; Filename: "{app}\%APP_EXE%"; Tasks: desktopicon
    echo.
    echo [Run]
    echo Filename: "{app}\%APP_EXE%"; Description: "Launch %APP_NAME%"; Flags: nowait postinstall skipifsilent
) > "setup.iss"

"%ISCC%" /Q setup.iss
if errorlevel 1 (
    echo [ERROR] ISCC failed. See setup.iss for details.
    pause
    exit /b 1
)

if not exist "dist\KIN1 Visuals Setup.exe" (
    echo [ERROR] Setup.exe not produced.
    pause
    exit /b 1
)

echo.
echo  ==================================================
echo   DONE: dist\KIN1 Visuals Setup.exe
echo  ==================================================
echo.
pause
exit /b 0