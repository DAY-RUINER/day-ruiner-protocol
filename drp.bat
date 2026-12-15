@echo off
cd /d %~dp0
where python >nul 2>nul && (python day_ruiner_protocol.py %*) || (py day_ruiner_protocol.py %*)
