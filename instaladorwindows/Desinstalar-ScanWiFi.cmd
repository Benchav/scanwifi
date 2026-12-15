@echo off
setlocal
chcp 65001 >nul
title Scan WiFi JoshBen - Desinstalador

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0desinstalar.ps1" %*
if errorlevel 1 (
  echo.
  echo La desinstalacion no se pudo completar. Revisa el mensaje anterior.
  pause
  exit /b 1
)
exit /b 0
