# Instalador Windows PWA (`instaladorwindows`)

Esta carpeta permite instalar Scan WiFi JoshBen en Windows 10/11 x64 como una **PWA con apariencia de aplicación nativa**, sin depender de un `.exe` propio sin firmar. Está pensada para equipos con **Smart App Control** activo.

## Cómo funciona

```text
instaladorwindows\
  Instalar-ScanWiFi.cmd       → doble clic para instalar
  Desinstalar-ScanWiFi.cmd    → desinstalador
  instalar.ps1                → lógica del instalador
  desinstalar.ps1             → lógica del desinstalador
  LEEME.txt                   → instrucciones para el usuario
  app\                        → generado por scripts/build_instaladorwindows.ps1
    runtime\                  → Python 3.12.10 embeddable x64 oficial (firmado PSF)
    assets\scanwifi.ico
    VERSION.txt
  exe\
    ScanWiFiJoshBen-Setup-0.7.0.exe → instalador Inno Setup único (equipos sin SAC o firmado)
  msi\
    ScanWiFiJoshBen-Setup-0.7.0.msi → instalador MSI único (funciona con Smart App Control activo)
```

Ambos instaladores empaquetan `app\` (runtime Python 3.12.10 firmado por la Python Software Foundation + backend + PWA), instalan en `%LOCALAPPDATA%\ScanWiFiJoshBen\app`, crean accesos directos, registran el protocolo local `scanwifi://` y arrancan el backend bajo demanda con `pythonw.exe` firmado. **No crean inicio automático en Windows**: en reposo no hay ningún proceso de Scan WiFi JoshBen ejecutándose. Nunca ejecutan `ScanWiFiJoshBen.exe` sin firmar, por lo que evitan el bloqueo 4551 de Smart App Control sobre la app.

### Cuál usar

- **`.msi`** (`instaladorwindows\msi\ScanWiFiJoshBen-Setup-0.7.0.msi`): recomendado para Windows 10/11 con **Smart App Control activo**. Windows Installer (`msiexec.exe`, firmado por Microsoft) ejecuta el paquete; las acciones personalizadas usan PowerShell de Windows y `pythonw.exe` firmado. Verificado en este PC con SAC activo: instala, inicia el servicio, crea accesos directos, desinstala y conserva `data\`.
- **`.exe`** (`instaladorwindows\exe\ScanWiFiJoshBen-Setup-0.7.0.exe`): instalador Inno Setup para compartir como `.exe` con equipos Windows 10/11 **sin Smart App Control activo**, o tras firmarlo con un certificado reconocido. El `.exe` exterior no está firmado y Smart App Control lo bloquea antes de abrirlo (código 4551).

Para firmar el `.exe` y/o `.msi` con un certificado de firma de código reconocido instalado en `Cert:\CurrentUser\My`:

```powershell
.\scripts\build_instaladorwindows.ps1 -CertificateThumbprint "<THUMBPRINT>"
```

El `.msi` se compila con WiX Toolset 3.14.1 (descarga fijada por SHA-256 en `build\cache`). En un equipo con Smart App Control que bloquee el `.exe` exterior sin firmar, usa el `.msi` o `Instalar-ScanWiFi.cmd`.

1. `instalar.ps1` copia la aplicación en `%LOCALAPPDATA%\ScanWiFiJoshBen\app`.
2. No crea inicio automático en Windows; elimina accesos de inicio automático antiguos si existen. El backend arranca únicamente bajo demanda.
3. Inicia el backend local en `http://127.0.0.1:8765` y comprueba `/api/health`.
4. Abre Microsoft Edge en `http://127.0.0.1:8765/?instalar=1` para que el usuario pulse **Instalar aplicación**. Esa pestaña es solo el paso de instalación: Edge exige una confirmación manual por seguridad y no permite instalar una PWA silenciosamente desde un instalador.
5. Crea en Inicio los accesos:
   - **Abrir Scan WiFi JoshBen**: inicia el backend si está detenido, espera `/api/health` y abre Edge con `--app=http://127.0.0.1:8765/`, una ventana tipo app nativa sin barra de direcciones.
   - **Instalar Scan WiFi JoshBen (abrir en Edge)**: abre la pestaña de instalación PWA en Edge.
   - En la ruta `.exe`/`.cmd` también hay acceso **Desinstalar Scan WiFi JoshBen**; en MSI la desinstalación se hace desde Configuración → Aplicaciones → Scan WiFi JoshBen.
6. La PWA instalada desde Edge crea además su propio acceso **Scan WiFi JoshBen** y se abre en ventana propia (`display: standalone`), con icono en Inicio y barra de tareas.
7. Registra el protocolo local `scanwifi://` en `HKCU\Software\Classes\scanwifi` para iniciar el backend bajo demanda desde la PWA.
8. Registra la entrada de desinstalación por usuario en `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ScanWiFiJoshBen` (en MSI la gestiona Windows Installer).

El desinstalador detiene el servicio, elimina accesos directos, protocolo `scanwifi://`, registro y archivos de la app, y pregunta si conservar `data\` y `logs\`. La PWA instalada en Edge se quita desde `edge://apps` o Configuración de Windows → Aplicaciones.

## Smart App Control y firma

- El backend usa el **Python 3.12.10 embeddable oficial** descargado de `python.org`; el build verifica el SHA-256 del ZIP y que `python.exe` y `pythonw.exe` tengan firma válida de **Python Software Foundation**.
- El frontend se ejecuta como PWA en **Microsoft Edge**, ambos componentes de confianza para Smart App Control.
- No se lanza ningún `.exe` propio sin firmar.
- Zeroconf se instala con sus extensiones `.pyd` eliminadas para forzar el respaldo Python puro, porque Smart App Control puede bloquear extensiones nativas sin firmar. El resto de dependencias nativas necesarias (pydantic-core, psutil, Pillow) cuentan con reputación aceptada en el equipo de pruebas.
- El instalador `.exe` clásico de Inno Setup sigue disponible en `dist\` para equipos sin Smart App Control, pero no se usa en esta ruta.

## Salir y cierre automático

- El botón **Salir** de la barra superior pide confirmación, llama a `POST /api/app/exit` con la cabecera local `X-ScanWiFi-Action: exit`, detiene Uvicorn, cierra la bandeja, libera el puerto `8765`, elimina `instance.json`, cierra la ventana (`window.close()`) y termina el proceso `pythonw.exe`.
- El frontend mantiene presencia mediante `POST /api/app/presence/heartbeat?client_id=...` cada 15 s y envía `navigator.sendBeacon` a `/api/app/presence/leave` en `pagehide`/`beforeunload`.
- El backend solo se cierra cuando no queda ningún cliente abierto. Hay un margen de gracia de 3 s para que una recarga de la página pueda registrarse de nuevo y cancelar el cierre.
- Si el navegador se cierra de forma anormal sin enviar `pagehide`, un watchdog elimina clientes inactivos tras 10 minutos y apaga el servicio.
- En modo CLI (`scanwifi ui`) el botón no aparece y el endpoint devuelve `409` para no detener servidores de desarrollo.
- Tras usar **Salir** o cerrar la PWA con la X, no queda ningún proceso de la app en ejecución. Al volver a abrir la PWA desde Edge, el shell en caché muestra la pantalla **Servicio local detenido** con el botón **Iniciar servicio y conectar** (`scanwifi://start`); el backend arranca bajo demanda y la app reconecta automáticamente. El acceso **Abrir Scan WiFi JoshBen** de Inicio también inicia el backend si está detenido antes de abrir la ventana de Edge en modo app.
- Si el backend se inicia pero ninguna ventana conecta en 90 segundos, se apaga automáticamente para no dejar procesos huérfanos.

## PWA

- `frontend/public/manifest.webmanifest`: nombre, iconos 192/512 y maskable, `display: standalone`, colores, atajos a Resumen/Dispositivos/Wi-Fi.
- `frontend/public/sw.js`: cachea solo el shell de la interfaz; **no intercepta ni cachea `/api`**.
- `frontend/public/icons/`: iconos PNG generados por `scripts/generate_pwa_icons.py`.
- `frontend/index.html`: manifest, theme-color, apple-touch-icon, captura temprana de `beforeinstallprompt`.
- `frontend/src/hooks/usePwa.ts`: consentimiento de red local, instalación, notificaciones opcionales y almacenamiento persistente.
- `frontend/src/components/PwaOnboarding.tsx`: pantalla de permisos y diagnóstico Wi-Fi/ubicación de Windows.
- El consentimiento de red local se guarda en `localStorage` (`scanwifi.pwa.network-consent.v1`); si no existe, el botón de escaneo abre la pantalla de permisos antes de iniciar el escaneo.
- Las credenciales del router y la contraseña Wi-Fi no se guardan y solo se solicitan bajo demanda.

## Reconstruir el instalador

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev,windows]"
.\scripts\build_instaladorwindows.ps1
```

El script:

1. Compila el frontend (`npm --prefix frontend run build`).
2. Genera los iconos PWA.
3. Descarga y verifica Python 3.12.10 embeddable x64.
4. Instala las dependencias para CPython 3.12 win_amd64.
5. Copia `src/scanwifi`, elimina `.pyd` de zeroconf y comprueba todos los imports con `runtime\python.exe`.
6. Deja la carpeta `instaladorwindows\app\` lista para distribuir junto con los scripts.
7. Compila con Inno Setup el instalador único `instaladorwindows\exe\ScanWiFiJoshBen-Setup-<version>.exe` (y lo firma si se pasa `-CertificateThumbprint`).
8. Compila con WiX Toolset el instalador MSI `instaladorwindows\msi\ScanWiFiJoshBen-Setup-<version>.msi` (compatible con Smart App Control).
9. Parámetros útiles: `-SkipInstaller` (omite `.exe`), `-SkipMsi` (omite `.msi`), `-SkipFrontend`, `-SkipIcons`, `-CertificateThumbprint`.

`instaladorwindows\app\` está ignorada por git para no versionar binarios; los scripts y el README sí se versionan.

## Pruebas

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests\test_pwa.py tests\test_instalador_windows.py tests\test_desktop.py
```

Prueba de instalación en una carpeta temporal (sin abrir Edge):

```powershell
.\instaladorwindows\instalar.ps1 -NoLaunch -InstallRoot "$env:TEMP\scanwifi-test"
Invoke-RestMethod http://127.0.0.1:8765/api/health
.\instaladorwindows\desinstalar.ps1 -Force -RemoveData -InstallRoot "$env:TEMP\scanwifi-test"
```

Prueba MSI en este PC (instala, inicia servicio y desinstala conservando datos):

```powershell
msiexec /i .\instaladorwindows\msi\ScanWiFiJoshBen-Setup-0.7.0.msi /qn /norestart
Invoke-RestMethod http://127.0.0.1:8765/api/health
msiexec /x .\instaladorwindows\msi\ScanWiFiJoshBen-Setup-0.7.0.msi /qn /norestart
```

## Limitaciones honestas

- La instalación de la PWA requiere un clic de confirmación en Edge (`Instalar aplicación`), por seguridad del navegador; no se puede instalar silenciosamente sin políticas administradas.
- El servicio local debe estar en ejecución para escanear la red; arranca bajo demanda al abrir la app y se detiene al cerrarla. En reposo no consume recursos ni mantiene procesos activos.
- El navegador no concede acceso directo a `netsh`, a la LAN ni al router; el consentimiento de la app habilita al servicio local, que es quien realiza el escaneo.
- Para listar redes Wi-Fi cercanas, Windows puede requerir Ubicación activada en Configuración → Privacidad y seguridad → Ubicación.
- Solo Windows 10/11 x64 con Microsoft Edge.
