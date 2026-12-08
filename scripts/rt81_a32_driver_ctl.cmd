@echo off
setlocal
set "DIR=%~dp0"
set "SYS=%DIR%rt81_a32_enabler.sys"
set "SVC=Rt81A32Enabler"

if /I "%~1"=="start" goto :do_start
if /I "%~1"=="stop"  goto :do_stop
if /I "%~1"=="test"  goto :do_test

echo Usage (Run as Administrator on Windows RT 8.1):
echo   %~nx0 start  - Register and start %SVC% driver
echo   %~nx0 test   - Run rt81_a32_probe.exe (saves rt81_a32_probe_drv.log)
echo   %~nx0 stop   - Stop (unpatch) and unregister %SVC% driver
echo.
echo NOTE: Windows RT 8.1 ARM32 has Kernel Patch Protection (PatchGuard / 0x109).
echo       Boot with "bcdedit /debug on" (and test-signing / local cert) for safe testing.
goto :eof

:do_start
sc query %SVC% >nul 2>&1
if %errorlevel%==0 (
    sc stop %SVC% >nul 2>&1
    sc delete %SVC% >nul 2>&1
)
sc create %SVC% type= kernel start= demand binPath= "%SYS%"
if errorlevel 1 exit /b %errorlevel%
sc start %SVC%
exit /b %errorlevel%

:do_test
"%DIR%rt81_a32_probe.exe" > "%DIR%rt81_a32_probe_drv.log" 2>&1
type "%DIR%rt81_a32_probe_drv.log"
goto :eof

:do_stop
sc stop %SVC%
sc delete %SVC%
goto :eof
