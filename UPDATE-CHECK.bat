@echo off
cd /d %~dp0
echo Checking Day Ruiner Protocol update...
echo.
call drp.bat tool sherlock
echo.
echo If you see the Sherlock usage card above, v1.1.0 is in place.
echo Now run drp.bat and look for the "Run one tool by itself" dropdown.
pause
