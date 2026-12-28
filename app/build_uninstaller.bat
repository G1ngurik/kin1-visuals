@echo off
setlocal enabledelayedexpansion
title KIN1 Visuals - Uninstaller Builder
cd /d "%~dp0"

set "APP_PY=uninstaller.py"
set "OUT_NAME=KIN1 Visuals Uninstall"
set "SRC_DIR=%~dp0"
if "%SRC_DIR:~-1%"=="\" set "SRC_DIR=%SRC_DIR:~0,-1%"

echo.
echo  ==================================================
echo   KIN1 Visuals - Uninstaller Builder
echo  ==================================================
echo.

if not exist "%SRC_DIR%\%APP_PY%" (
    echo [ERROR] %APP_PY% not found in %SRC_DIR%
    pause
    exit /b 1
)

rem ---------- python ----------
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
    pause
    exit /b 1
)
echo [1/4] Python OK

rem ---------- pyinstaller ----------
echo [2/4] Installing PyInstaller...
%PY% -m pip install --upgrade --quiet pyinstaller
if errorlevel 1 (
    echo [ERROR] pip install failed
    pause
    exit /b 1
)

rem ---------- clean ----------
if exist "%SRC_DIR%\build_uninst" rmdir /S /Q "%SRC_DIR%\build_uninst" >nul 2>nul
if exist "%SRC_DIR%\dist\%OUT_NAME%.exe" del /Q "%SRC_DIR%\dist\%OUT_NAME%.exe" >nul 2>nul

rem ---------- build (branch by icon presence) ----------
if exist "%SRC_DIR%\kin1.ico" goto build_with_icon

echo [3/4] No kin1.ico - building without icon
echo [4/4] Building uninstaller exe...
%PY% -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name "%OUT_NAME%" ^
    --distpath "%SRC_DIR%\dist" ^
    --workpath "%SRC_DIR%\build_uninst" ^
    --specpath "%SRC_DIR%\build_uninst" ^
    "%SRC_DIR%\%APP_PY%"
goto after_build

:build_with_icon
echo [3/4] Icon: %SRC_DIR%\kin1.ico
echo [4/4] Building uninstaller exe...
%PY% -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name "%OUT_NAME%" ^
    --distpath "%SRC_DIR%\dist" ^
    --workpath "%SRC_DIR%\build_uninst" ^
    --specpath "%SRC_DIR%\build_uninst" ^
    --icon "%SRC_DIR%\kin1.ico" ^
    "%SRC_DIR%\%APP_PY%"

:after_build
if errorlevel 1 (
    echo [ERROR] PyInstaller failed
    pause
    exit /b 1
)

if not exist "%SRC_DIR%\dist\%OUT_NAME%.exe" (
    echo [ERROR] dist\%OUT_NAME%.exe not produced
    pause
    exit /b 1
)

echo.
echo  ==================================================
echo   DONE: dist\%OUT_NAME%.exe
echo  ==================================================
echo.
pause
exit /b 0