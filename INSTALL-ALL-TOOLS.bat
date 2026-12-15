@echo off
title DAY RUINER PROTOCOL - Install Tools
cd /d %~dp0
where python >nul 2>nul && (python install_all_tools.py %*) || (py install_all_tools.py %*)
pause
