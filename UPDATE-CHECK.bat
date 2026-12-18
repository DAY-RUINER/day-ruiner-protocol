@echo off
cd /d %~dp0
echo Checking Day Ruiner Protocol update...
echo.
call drp.bat tool sherlock
echo.
echo If you see the Sherlock usage card above, the update landed.
echo Now run drp.bat - the badge should say v1.1.6 - then reopen the installer;
echo it should show your real installed count without re-downloading.
pause
