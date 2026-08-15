@echo off
setlocal EnableExtensions EnableDelayedExpansion
title AETHRA-SEC

rem ==========================================================================
rem  AETHRA-SEC launcher for Windows.
rem
rem    run.bat            start the console (sets everything up on first run)
rem    run.bat check      environment diagnostic, no GUI
rem    run.bat capture-test   ask tshark directly why no packets arrive
rem    run.bat seed       regenerate the demo dataset
rem    run.bat reset      drop the database and rebuild it with demo data
rem    run.bat clean      drop the database and rebuild it EMPTY -- no demo
rem                       data, so everything you see came from your network
rem    run.bat install    reinstall dependencies
rem    run.bat test       run the test suite
rem    run.bat admin      restart elevated, for real scanning and capture
rem    run.bat help       this list
rem
rem  Everything installs into a .venv folder beside this script, so nothing
rem  is written to the system Python. Delete .venv to start over.
rem ==========================================================================

rem Run from the script's own folder, whatever the caller's directory is.
cd /d "%~dp0"

set "VENV=.venv"
set "STAMP=%VENV%\.deps-ok"
set "DBSTAMP=%VENV%\.db-ok"
set "ACTION=%~1"

if /i "%ACTION%"=="help"  goto usage
if /i "%ACTION%"=="/?"    goto usage
if /i "%ACTION%"=="-h"    goto usage
if /i "%ACTION%"=="admin" goto elevate

echo.
echo  AETHRA-SEC
echo  A Unified System for Automated Penetration Testing with Real-Time
echo  Network Traffic Analysis and Immediate Threat Mitigation Recommendation
echo.

rem ---------------------------------------------------------------------- rem
rem  1. Locate a usable Python.
rem     The py launcher is the reliable one on Windows; python.exe on PATH may
rem     be the Microsoft Store stub, which exits 9009 instead of running.
rem ---------------------------------------------------------------------- rem
set "PY="
py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
if not defined PY (
    python -c "import sys" >nul 2>&1 && set "PY=python"
)
if not defined PY (
    echo  [X] Python was not found.
    echo.
    echo      Install Python 3.9 or newer from https://www.python.org/downloads/
    echo      During setup, tick "Add python.exe to PATH" and make sure
    echo      "tcl/tk and IDLE" is selected -- the interface needs it.
    goto fail
)

%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>&1
if errorlevel 1 (
    for /f "tokens=*" %%v in ('%PY% -c "import sys; print(sys.version.split()[0])" 2^>nul') do set "FOUND=%%v"
    echo  [X] Python !FOUND! is too old. AETHRA-SEC needs 3.9 or newer.
    goto fail
)

rem ---------------------------------------------------------------------- rem
rem  2. Create the virtual environment on first run.
rem     If venv creation fails -- a stripped-down Python without ensurepip,
rem     for instance -- fall back to the interpreter we already found rather
rem     than stopping. A working install matters more than an isolated one.
rem ---------------------------------------------------------------------- rem
if not exist "%VENV%\Scripts\python.exe" (
    echo  [*] Creating the virtual environment ^(first run, takes a moment^)...
    %PY% -m venv "%VENV%" >nul 2>&1
)

if exist "%VENV%\Scripts\python.exe" (
    set "PYEXE=%VENV%\Scripts\python.exe"
) else (
    echo  [!] Could not create a virtual environment; using the system Python.
    set "PYEXE=%PY%"
    set "STAMP=.deps-ok"
    set "DBSTAMP=.db-ok"
)

rem ---------------------------------------------------------------------- rem
rem  3. Tkinter. This one cannot be fixed with pip -- it ships with Python
rem     itself, so the only cure is reinstalling Python with tcl/tk enabled.
rem     Checked before the dependency install so the user is not made to sit
rem     through a download that cannot help them.
rem ---------------------------------------------------------------------- rem
if /i not "%ACTION%"=="check" if /i not "%ACTION%"=="capture-test" (
    %PYEXE% -c "import tkinter" >nul 2>&1
    if errorlevel 1 (
        echo  [X] This Python has no Tkinter, so the interface cannot start.
        echo.
        echo      Reinstall Python from https://www.python.org/downloads/ and
        echo      tick "tcl/tk and IDLE" in the optional features step.
        echo      pip cannot install Tkinter -- it is part of Python itself.
        echo.
        echo      To check the rest of the environment meanwhile:  run.bat check
        goto fail
    )
)

rem ---------------------------------------------------------------------- rem
rem  4. Dependencies. Installed once, then skipped via a stamp file.
rem     Use "run.bat install" to force a reinstall.
rem ---------------------------------------------------------------------- rem
if /i "%ACTION%"=="install" del /q "%STAMP%" >nul 2>&1

if not exist "%STAMP%" (
    echo  [*] Installing dependencies...
    %PYEXE% -m pip install --upgrade pip --quiet --disable-pip-version-check >nul 2>&1
    %PYEXE% -m pip install -r requirements.txt --quiet --disable-pip-version-check
    if errorlevel 1 (
        rem python-nmap is the one that commonly fails to build a wheel.
        rem It is optional: without it the scanner runs in simulation and
        rem says so, so install everything else and carry on.
        echo  [!] Some packages failed. Installing the rest without them...
        rem Kept on one line: caret continuations are unreliable inside a
        rem parenthesised block.
        %PYEXE% -m pip install --quiet --disable-pip-version-check customtkinter pillow matplotlib mysql-connector-python reportlab openpyxl psutil bcrypt
        if errorlevel 1 (
            echo  [X] Dependency installation failed.
            echo      Check your internet connection, then try:  run.bat install
            goto fail
        )
        echo  [!] Optional integrations were skipped. Those subsystems will
        echo      run in simulation mode and are badged SIMULATED on screen.
    )
    echo done> "%STAMP%"
)

rem ---------------------------------------------------------------------- rem
rem  5. Database. bootstrap is idempotent, so re-running it is harmless.
rem ---------------------------------------------------------------------- rem
if /i "%ACTION%"=="reset" (
    echo  [*] Rebuilding the database with demo data...
    %PYEXE% -m aethra.database.bootstrap --reset --seed
    if errorlevel 1 goto fail
    echo done> "%DBSTAMP%"
    echo  [ok] Database rebuilt.
    goto done
)

if /i "%ACTION%"=="clean" (
    echo  [*] Rebuilding the database with no demo data...
    %PYEXE% -m aethra.database.bootstrap --reset
    if errorlevel 1 goto fail
    echo done> "%DBSTAMP%"
    echo  [ok] Database is empty apart from roles, the admin account and the
    echo       mitigation knowledge base. Every row from here on is yours.
    goto done
)

if /i "%ACTION%"=="seed" (
    echo  [*] Regenerating the demo dataset...
    %PYEXE% -m aethra.database.bootstrap --seed
    if errorlevel 1 goto fail
    echo done> "%DBSTAMP%"
    echo  [ok] Demo data ready.
    goto done
)

rem Gated on a stamp rather than on the SQLite file: with MySQL configured
rem that file never appears, and testing for it would announce "first run"
rem on every launch.
if not exist "%DBSTAMP%" (
    echo  [*] Preparing the database with a demo dataset ^(first run^)...
    %PYEXE% -m aethra.database.bootstrap --seed
    if errorlevel 1 (
        echo  [X] Database setup failed. See the message above.
        goto fail
    )
    echo done> "%DBSTAMP%"
    echo.
    echo  [ok] Sign in as  admin / Admin@123
    echo       Change that password immediately: Settings ^> Profile.
    echo.
)

rem ---------------------------------------------------------------------- rem
rem  6. Dispatch.
rem ---------------------------------------------------------------------- rem
if /i "%ACTION%"=="check" (
    %PYEXE% main.py --check
    goto done
)

if /i "%ACTION%"=="capture-test" (
    rem Second argument is an optional interface name.
    %PYEXE% main.py --capture-test %2
    echo.
    pause
    goto done
)

if /i "%ACTION%"=="test" (
    %PYEXE% -m pip install pytest --quiet --disable-pip-version-check >nul 2>&1
    %PYEXE% -m pytest tests\ -q
    goto done
)

if /i "%ACTION%"=="install" (
    echo  [ok] Dependencies installed.
    goto done
)

if defined ACTION (
    echo  [X] Unknown option "%ACTION%".
    echo.
    goto usage
)

rem Scanning and packet capture need Administrator. Say so plainly rather
rem than letting the user wonder why every result is badged SIMULATED.
net session >nul 2>&1
if errorlevel 1 (
    echo  [i] Running without Administrator rights.
    echo      Live capture and OS-detection scans will be unavailable, and
    echo      those subsystems will fall back to simulation.
    echo      For real results:  run.bat admin
    echo.
)

echo  [*] Starting AETHRA-SEC...
echo.
%PYEXE% main.py
if errorlevel 1 goto fail
goto done


rem ======================================================================= rem
:elevate
echo  [*] Restarting with Administrator rights...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" >nul 2>&1
if errorlevel 1 (
    echo  [X] Could not elevate. Right-click run.bat and pick
    echo      "Run as administrator" instead.
    goto fail
)
goto :eof


rem ======================================================================= rem
:usage
echo.
echo  AETHRA-SEC launcher
echo.
echo    run.bat            start the console
echo    run.bat check      environment diagnostic, no GUI
echo    run.bat capture-test [iface]   ask tshark why no packets arrive
echo    run.bat seed       regenerate the demo dataset
echo    run.bat reset      drop the database and rebuild with demo data
echo    run.bat clean      drop the database and rebuild it EMPTY (no demo data)
echo    run.bat install    reinstall dependencies
echo    run.bat test       run the test suite
echo    run.bat admin      restart elevated, for real scanning and capture
echo    run.bat help       this list
echo.
goto done


rem ======================================================================= rem
:fail
echo.
echo  Run "run.bat check" for a full diagnostic, or see docs\USER_GUIDE.md
echo  section 10 for troubleshooting.
echo.
pause
endlocal
exit /b 1


rem ======================================================================= rem
:done
endlocal
exit /b 0
