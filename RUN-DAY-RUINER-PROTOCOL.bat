@echo off
title DAY RUINER PROTOCOL
cd /d %~dp0
where python >nul 2>nul && (python day_ruiner_protocol.py serve) || (py day_ruiner_protocol.py serve)
pause
