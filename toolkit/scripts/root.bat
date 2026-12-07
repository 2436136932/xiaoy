@echo off
setlocal enabledelayedexpansion

:: ============================================================
::  vivo Y75 (PD1718) Temporary Root
::  Usage:  root.bat            -> elevate, show result
::          root.bat "command"  -> elevate then run command
::  Doc:    ../README.md  (Chinese)
:: ============================================================

set "HERE=%~dp0"
set "BIN=%HERE%..\bin"
set "ADKDIR=%HERE%..\adb"
set "TMP=/data/local/tmp"
set "WORK=%TEMP%\y75root_work"
if not exist "%WORK%" mkdir "%WORK%" >nul 2>&1

:: prefer bundled adb
if exist "%ADKDIR%\adb.exe" (
    set "ADB=%ADKDIR%\adb.exe"
    set "PATH=%ADKDIR%;%PATH%"
) else (
    set "ADB=adb"
)

echo ==============================================
echo   vivo Y75 Temporary Root  (CVE-2020-0069)
echo ==============================================
echo.

:: ---------- 1. adb available ----------
"%ADB%" version > "%WORK%\ver.txt" 2>&1
findstr /i /c:"Android Debug Bridge" "%WORK%\ver.txt" >nul
if errorlevel 1 (
    echo [x] adb not usable: %ADB%
    echo     Keep the bundled ..\adb folder next to scripts\,
    echo     or install platform-tools into PATH.
    echo.
    type "%WORK%\ver.txt"
    goto :fail
)
echo [1/6] adb OK

:: ---------- 2. detect device ----------
"%ADB%" devices > "%WORK%\dev.txt" 2>&1
set "SERIAL="
for /f "tokens=1" %%d in ('findstr /r /c:"device$" "%WORK%\dev.txt"') do (
    if not defined SERIAL set "SERIAL=%%d"
)
if not defined SERIAL (
    echo [x] No device found
    echo     1. Enable USB debugging in developer options
    echo     2. Connect the data cable
    echo     3. Unlock screen and accept the authorization prompt
    echo.
    echo     adb devices says:
    type "%WORK%\dev.txt"
    goto :fail
)
echo [2/6] device: !SERIAL!

:: ---------- 3. verify model ----------
set "MODEL="
"%ADB%" shell getprop ro.product.model > "%WORK%\model.txt" 2>nul
for /f "usebackq delims=" %%m in ("%WORK%\model.txt") do if not defined MODEL set "MODEL=%%m"
set "ANDROID="
"%ADB%" shell getprop ro.build.version.release > "%WORK%\ver2.txt" 2>nul
for /f "usebackq delims=" %%v in ("%WORK%\ver2.txt") do if not defined ANDROID set "ANDROID=%%v"
echo [3/6] model: !MODEL!   android: !ANDROID!
echo !MODEL! | findstr /i "Y75" >nul
if errorlevel 1 (
    echo.
    echo [WARN] Model is not vivo Y75
    echo        Every offset here is hardcoded for this exact model.
    echo        Another model may kernel-panic.
    echo.
    choice /c YN /m "Continue anyway"
    if errorlevel 2 goto :fail
)

:: ---------- 4. push binaries ----------
echo [4/6] pushing binaries...
"%ADB%" push "%BIN%\proot"   "%TMP%/proot"   >nul 2>&1
"%ADB%" push "%BIN%\tr"      "%TMP%/tr"      >nul 2>&1
"%ADB%" push "%BIN%\rootcmd" "%TMP%/rootcmd" >nul 2>&1
"%ADB%" shell "chmod 755 %TMP%/proot %TMP%/tr %TMP%/rootcmd" >nul 2>&1

:: ---------- 5. cmdq health ----------
echo [5/6] checking cmdq driver...
"%ADB%" shell "cd %TMP% && ./tr" > "%WORK%\tr.txt" 2>&1
findstr /c:"read OK" "%WORK%\tr.txt" >nul
if errorlevel 1 (
    echo.
    echo [x] cmdq driver is UNHEALTHY
    echo.
    echo     Reboot the phone first:
    echo         adb reboot
    echo     Wait about 60 seconds, then run this script again.
    echo.
    echo     --- diagnostic ---
    type "%WORK%\tr.txt"
    goto :fail
)
echo       cmdq OK

:: ---------- 6. elevate ----------
echo [6/6] elevating...
"%ADB%" shell "cd %TMP% && rm -f .probe .rc_out" >nul 2>&1

if "%~1"=="" goto :elevate_show
goto :elevate_run

:elevate_show
"%ADB%" shell "cd %TMP% && ./proot" >nul 2>&1
"%ADB%" shell "cat %TMP%/.probe" > "%WORK%\probe.txt" 2>&1
echo.
type "%WORK%\probe.txt"
echo.
findstr /c:"getuid=0" "%WORK%\probe.txt" >nul
if errorlevel 1 (
    echo [x] elevation FAILED - reboot the phone and retry
    goto :fail
)
echo ==============================================
echo   [OK] ROOT achieved   uid=0
echo ==============================================
echo.
echo   Run a command:  root.bat "id; ls /data/data"
echo   Temporary root - rerun this script when needed.
endlocal
exit /b 0

:elevate_run
"%ADB%" shell "cd %TMP% && ./rootcmd '%~1'" >nul 2>&1
"%ADB%" shell "cat %TMP%/.rc_out" > "%WORK%\rc.txt" 2>&1
echo.
echo --- command output ---
type "%WORK%\rc.txt"
echo ----------------------
endlocal
exit /b 0

:fail
echo.
echo FAILED - fix the issue above and retry.
endlocal
exit /b 1
