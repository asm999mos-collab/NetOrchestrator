@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul

REM ============================================================================
REM  DPN build -> dist\DPN\ (onedir, runs as admin)
REM
REM  This file is ASCII-only ON PURPOSE: cmd.exe mis-parses UTF-8 text
REM  (Cyrillic) saved without a BOM, so every message below is English.
REM  Line endings are CRLF for the same reason.
REM
REM  Steps:
REM    1. create the virtual environment if it is missing
REM    2. install dependencies (requirements.txt + pyinstaller)
REM    3. fetch engine binaries into bin\ when something is missing
REM    4. verify all 6 required binaries are present
REM    5. build with PyInstaller (onedir, windowed, uac-admin)
REM    6. copy bin\ and configs\lists next to the exe
REM
REM  Set NO_PAUSE=1 to skip the final pause (CI / automated runs).
REM ============================================================================

cd /d "%~dp0"

REM Keep Python output UTF-8 so engine messages survive redirection.
set "PYTHONIOENCODING=utf-8"
set "PYTHONUTF8=1"

set "VENV_PY=.venv\Scripts\python.exe"
set "APP_NAME=DPN"
set "DIST_DIR=dist"
set "BUILD_DIR=build"
set "OUT_DIR=%DIST_DIR%\%APP_NAME%"
set "EXE_PATH=%OUT_DIR%\%APP_NAME%.exe"
set "ICON_PATH=%~dp0assets\dpn.ico"

echo.
echo === DPN build ===
echo.

REM --- 1. Virtual environment ------------------------------------------------
if not exist "%VENV_PY%" (
    echo [1/6] Creating virtual environment...
    py -3 -m venv .venv || goto :error
) else (
    echo [1/6] Virtual environment already present.
)

REM --- 2. Dependencies -------------------------------------------------------
echo [2/6] Installing dependencies...
"%VENV_PY%" -m pip install --disable-pip-version-check -q -r requirements.txt pyinstaller || goto :error

REM --- 3. Engine binaries ----------------------------------------------------
REM Required set: winws.exe + WinDivert (zapret), ciadpi.exe (ByeDPI),
REM sing-box.exe (sing-box) and the QUIC fake packet for --dpi-desync-fake-quic.
set "REQUIRED_BIN=winws.exe WinDivert.dll WinDivert64.sys ciadpi.exe sing-box.exe quic_initial_www_google_com.bin"

set "NEED_BIN=0"
for %%F in (%REQUIRED_BIN%) do (
    if not exist "bin\%%F" set "NEED_BIN=1"
)
if "!NEED_BIN!"=="1" (
    echo [3/6] Downloading engine binaries into bin\ ...
    "%VENV_PY%" scripts\fetch_binaries.py || goto :error
) else (
    echo [3/6] Engine binaries already in bin\.
)

REM --- 4. Hard check: every binary must exist after the download -------------
set "MISSING="
for %%F in (%REQUIRED_BIN%) do (
    if not exist "bin\%%F" set "MISSING=!MISSING! %%F"
)
if not "!MISSING!"=="" (
    echo ERROR: missing binaries after download:!MISSING!
    goto :error
)
echo [4/6] All 6 binaries are present.

REM --- 5. PyInstaller --------------------------------------------------------
echo [5/6] Building with PyInstaller ^(onedir, windowed, uac-admin^)...

REM Generate assets\dpn.ico if it is missing (branded D icon).
if not exist "%ICON_PATH%" (
    "%VENV_PY%" -c "from ui.widgets import save_dpn_icon; save_dpn_icon()" || goto :error
)

REM Kill any running instances that might lock files.
taskkill /F /IM DPN.exe /IM NetOrchestrator.exe /IM ciadpi.exe /IM winws.exe /IM sing-box.exe >nul 2>&1
sc stop WinDivert >nul 2>&1

if exist "%BUILD_DIR%" rmdir /s /q "%BUILD_DIR%"
if exist "%OUT_DIR%" rmdir /s /q "%OUT_DIR%"

REM If dist\DPN still exists (locked by WinDivert64.sys), rename it.
if exist "%OUT_DIR%" move /Y "%OUT_DIR%" "%OUT_DIR%_old_%RANDOM%" >nul 2>&1

"%VENV_PY%" -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --onedir ^
    --windowed ^
    --uac-admin ^
    --name "%APP_NAME%" ^
    --icon "%ICON_PATH%" ^
    --distpath "%DIST_DIR%" ^
    --workpath "%BUILD_DIR%" ^
    --specpath "%BUILD_DIR%" ^
    --paths "." ^
    --hidden-import "core" ^
    --hidden-import "core.calibrator" ^
    --hidden-import "core.checker" ^
    --hidden-import "core.cleaner" ^
    --hidden-import "core.profiles" ^
    --hidden-import "core.process_manager" ^
    --hidden-import "core.settings" ^
    --hidden-import "core.singbox" ^
    --hidden-import "core.updater" ^
    --hidden-import "core.watchdog" ^
    --hidden-import "socksio" ^
    --hidden-import "ui" ^
    --hidden-import "ui.main_window" ^
    --hidden-import "ui.styles" ^
    --hidden-import "ui.widgets" ^
    --collect-submodules "PySide6" ^
    main.py

if errorlevel 1 goto :error

REM --- 6. Resources next to the exe ------------------------------------------
echo [6/6] Copying bin\ and configs\lists into %OUT_DIR%\ ...

if not exist "%OUT_DIR%" (
    echo ERROR: %OUT_DIR% was not created.
    goto :error
)
if not exist "%EXE_PATH%" (
    echo ERROR: %EXE_PATH% was not produced.
    goto :error
)

if exist "%OUT_DIR%\bin" rmdir /s /q "%OUT_DIR%\bin"
xcopy /e /i /q /y "bin" "%OUT_DIR%\bin" >nul || goto :error

if not exist "%OUT_DIR%\configs" mkdir "%OUT_DIR%\configs"
if not exist "%OUT_DIR%\configs\hostlists" mkdir "%OUT_DIR%\configs\hostlists"
if not exist "%OUT_DIR%\configs\lists" mkdir "%OUT_DIR%\configs\lists"
if not exist "%OUT_DIR%\configs\lists\ipset" mkdir "%OUT_DIR%\configs\lists\ipset"
if not exist "%OUT_DIR%\configs\lists\domains" mkdir "%OUT_DIR%\configs\lists\domains"
if not exist "%OUT_DIR%\configs\lists\ruleset" mkdir "%OUT_DIR%\configs\lists\ruleset"

REM IP/domain lists and rulesets come from the working configs\lists as-is.
if exist "configs\lists" (
    xcopy /e /i /q /y "configs\lists" "%OUT_DIR%\configs\lists" >nul || goto :error
) else (
    echo WARNING: configs\lists not found - lists were not copied.
)
if exist "configs\hostlists" (
    xcopy /e /i /q /y "configs\hostlists" "%OUT_DIR%\configs\hostlists" >nul
)

echo.
echo === Build OK: %EXE_PATH% ===
echo.
echo Elevation to admin is baked into the manifest ^(uac-admin^).
echo.
if not defined NO_PAUSE pause
exit /b 0

:error
echo.
echo *** BUILD FAILED ***
echo.
if not defined NO_PAUSE pause
exit /b 1
