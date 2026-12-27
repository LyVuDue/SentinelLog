@echo off
title SentinelLog (127.0.0.1:4102)
cd /d "%~dp0"
node server.js --open
pause
