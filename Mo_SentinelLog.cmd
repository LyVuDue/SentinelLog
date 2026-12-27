@echo off
title SentinelLog Mini-SIEM (127.0.0.1:4102)
cd /d "%~dp0"
start "" "http://127.0.0.1:4102"
node server.js
pause
