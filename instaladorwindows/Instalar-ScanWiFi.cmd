@echo off
setlocal
chcp 65001 >nul
title Scan WiFi JoshBen - Instalador PWA

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0instalar.ps1" %*
if errorlevel 1 (
  echo.
  echo La instalacion no se pudo completar. Revisa el mensaje anterior.
  pause
  exit /b 1
)
echo.
echo Instalacion finalizada. Puedes cerrar esta ventana.
timeout /t 4 /nobreak >nul
exit /b 0
