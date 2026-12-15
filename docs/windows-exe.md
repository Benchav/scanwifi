# Versión Windows `.exe` — rama `instal_windows`

> Para equipos con Smart App Control activo se recomienda la ruta PWA documentada en
> [Instalador Windows PWA](instalador-windows-pwa.md), que no requiere un `.exe` propio firmado.

Esta rama añade el empaquetado de Scan WiFi JoshBen como aplicación de escritorio para Windows 10/11 x64, sin requerir Python instalado en el equipo del usuario.

## Qué se genera

```text
dist/
  ScanWiFiJoshBen/
    ScanWiFiJoshBen.exe
    _internal/...
  ScanWiFiJoshBen-Portable-0.7.0.zip
  ScanWiFiJoshBen-Setup-0.7.0.exe
  SHA256SUMS-0.7.0.txt
```

- **Instalador `.exe` clásico (PyInstaller)**: se genera en `dist\ScanWiFiJoshBen-Setup-0.7.0.exe`; instala por usuario en `%LOCALAPPDATA%\Programs\ScanWiFiJoshBen`, crea accesos directos en Inicio y escritorio (opcional) e incluye desinstalador. No requiere administrador, pero en equipos con Smart App Control activo el binario interno sin firmar puede ser bloqueado con código 4551.
- **Instalador `.exe` PWA (recomendado para compartir)**: `instaladorwindows\exe\ScanWiFiJoshBen-Setup-0.7.0.exe`, generado por `scripts\build_instaladorwindows.ps1`; instala el runtime Python firmado y la PWA sin lanzar ejecutables propios sin firmar. Ver [Instalador Windows PWA](instalador-windows-pwa.md).
- **Portable ZIP**: se descomprime y se ejecuta `ScanWiFiJoshBen.exe` directamente.
- **SHA256SUMS**: hashes de los artefactos para verificar la descarga.

## Comportamiento

1. Al abrir la aplicación se inicia un servidor local en `127.0.0.1`.
2. Usa el puerto `8765`; si está ocupado, busca el siguiente libre.
3. Abre el panel en el navegador predeterminado.
4. Queda un icono en la bandeja del sistema con:
   - Abrir panel
   - Abrir carpeta de datos
   - Reiniciar servicio
   - Detener y salir
5. Si se abre una segunda instancia con el mismo perfil, no duplica el servidor: abre el panel ya existente.
6. El proceso no muestra consola negra (`console=False`) y registra su actividad en `logs/app.log`.

## Datos del usuario

La base SQLite, reportes, herramientas opcionales y logs se guardan en:

```text
%LOCALAPPDATA%\ScanWiFiJoshBen\
  data\scanwifi.db
  data\exports\
  data\tools\
  data\oui_cache.json
  logs\app.log
  instance.json
```

El desinstalador no elimina `%LOCALAPPDATA%\ScanWiFiJoshBen` para conservar historial y línea base. Se puede borrar manualmente si se desea reiniciar desde cero.

La aplicación solo escucha en `127.0.0.1`; no expone el panel a la red local ni a Internet.

## Compilar en Windows

Requisitos:

- Windows 10/11 x64
- Python 3.11+ (recomendado 3.12+)
- Node.js 20+
- Inno Setup 6 (para el instalador `.exe`)

```powershell
git switch instal_windows
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,windows]"
winget install --id JRSoftware.InnoSetup -e
.\scripts\build_windows.ps1
```

Si no se instala Inno Setup, el script genera igualmente el ejecutable y el ZIP portable y avisa de que falta el instalador.

Parámetros útiles:

```powershell
.\scripts\build_windows.ps1 -SkipFrontend
.\scripts\build_windows.ps1 -SkipInstaller
.\scripts\build_windows.ps1 -CertificateThumbprint "<THUMBPRINT>"
```

El script compila el frontend, regenera el icono, ejecuta PyInstaller, crea el ZIP portable, compila el instalador con Inno Setup y calcula los hashes SHA-256.

## Firma de código y Smart App Control

**Importante:** un `.exe` sin firmar puede ser bloqueado por **Smart App Control** en Windows 11, sin opción de "ejecutar de todas formas". No se recomienda desactivar Smart App Control (requiere restablecer el sistema). Para distribuir a equipos con esa protección activa hace falta firmar con un certificado de firma de código reconocido (certificado OV/EV o un servicio como Azure Trusted Signing).

El script admite firma opcional si el certificado está instalado en `Cert:\CurrentUser\My` y su cadena es de confianza:

```powershell
.\scripts\build_windows.ps1 -CertificateThumbprint "ABCDEF..."
```

- Firma con SHA-256 y sello de tiempo (`http://timestamp.digicert.com` por defecto; se puede cambiar con `-TimestampUrl`).
- Firma el ejecutable portable antes de empaquetarlo y el instalador después de compilarlo.
- Un certificado autofirmado no es aceptado por Smart App Control aunque se instale en el almacén de confianza del usuario.

Sin certificado, Windows SmartScreen puede mostrar una advertencia en otros equipos ("Más información → Ejecutar de todas formas"). En equipos con Smart App Control activo, el bloqueo es total.

## Pruebas y CI

Pruebas locales del lanzador y del empaquetado:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests\test_desktop.py tests\test_packaging.py
```

El workflow `.github/workflows/build-windows-exe.yml` se ejecuta en `windows-latest` al hacer push a `instal_windows`, al crear tags `v*` o manualmente con `workflow_dispatch`. Además de compilar:

1. Ejecuta la suite de tests.
2. Arranca el `.exe` real y comprueba `/api/health`, el panel web y la creación de SQLite.
3. Instala el instalador en silencio, verifica archivos y ejecuta el desinstalador.
4. Publica los artefactos descargables en la ejecución del workflow.

## Diagnóstico del ejecutable

El ejecutable acepta argumentos para pruebas automatizadas o diagnóstico:

```powershell
.\dist\ScanWiFiJoshBen\ScanWiFiJoshBen.exe --no-tray --no-browser --port 8799 --data-dir "$env:TEMP\scanwifi-exe-test"
```

Después se puede comprobar desde otra terminal:

```powershell
Invoke-RestMethod http://127.0.0.1:8799/api/health
```

El resultado y los errores quedan en `<data-dir>\logs\app.log`. Como el ejecutable no tiene consola, no imprime salida en la terminal.

## Limitaciones

- Solo Windows x64.
- El ejecutable no está firmado por defecto; revisa la sección de firma y Smart App Control.
- El CLI oficial de Ookla no se redistribuye dentro del `.exe`; se descarga desde la interfaz aceptando su licencia.
- Nmap y Npcap/Scapy siguen siendo opcionales y externos.
- La aplicación escanea la red a la que esté conectado el PC; no es un servicio cloud.
- La contraseña Wi-Fi y las credenciales del router no se guardan en el ejecutable.
