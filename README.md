# Scan WiFi JoshBen

Panel profesional de auditoría de red local: descubre dispositivos conectados, identifica fabricante/modelo/sistema operativo, evalúa la confianza de la red y mide la velocidad real de Internet contra Speedtest.net.

Combina un motor Python asíncrono (ARP, ICMP, TCP, mDNS, SSDP/UPnP, WSD, NetBIOS, LLMNR, SNMP, DNS inverso, banners y TTL) con una interfaz React + TypeScript servida localmente.

## Capacidades principales


### Escaneo de dispositivos

- Descubrimiento híbrido L2/L3 con ARP nativo, ICMP y TCP sobre toda la subred.
- Barrido profundo opcional para despertar equipos en reposo y encontrar hosts que no responden al primer ARP.
- Fingerprinting multi-protocolo:
  - mDNS / Bonjour / DNS-SD.
  - SSDP / UPnP con lectura segura de descriptores XML.
  - WS-Discovery para Windows, impresoras y cámaras ONVIF.
  - NetBIOS NBSTAT, LLMNR, mDNS PTR y DNS inverso.
  - SNMPv1 (`public`) para routers, impresoras y NAS.
  - Puertos TCP de alta señal, banners SSH/HTTP y títulos de paneles web.
  - TTL y base OUI IEEE/Wireshark.
- Clasificación de SO (`Android`, `iOS`, `Windows`, `Linux`, `macOS`, `Embebido/RTOS`) y tipo de dispositivo.
- Resolución de nombres exactos desde mDNS/Bonjour, SSDP/UPnP, NetBIOS, LLMNR, SNMP, DNS inverso, hostname local, títulos HTTP, Nmap y lista de clientes del router.
- **Cero nombres inventados:** si un dispositivo no expone su nombre, se muestra “Nombre no expuesto” con su IP, MAC, fabricante, perfil y evidencia; nunca una etiqueta falsa.
- **Diagnóstico de nombres por protocolo:** indica qué respondió mDNS, SSDP, WSD, NetBIOS, LLMNR, DNS inverso, SNMP, HTTP o el router, incluyendo respuestas genéricas descartadas como `Android`.
- **Resolución de nombres bajo demanda:** botón “Resolver nombres ahora” en la ficha para consultar protocolos activamente y guardar la evidencia.
- **Identidades multi-MAC:** vincula una MAC privada rotada con un equipo conocido; el nombre, la autorización y el bloqueo se comparten entre sus MAC.
- **Modelo de confianza honesto:** los equipos nuevos o con MAC aleatoria nueva se marcan como `NO RECONOCIDO`; solo los bloqueados explícitamente son `INTRUSO`.
- **Modo validación por presencia:** apaga el Wi-Fi de un dispositivo desconocido, observa cuál desaparece y asígnale su nombre real.
- **Contraseña Wi-Fi y conexión por QR:** muestra bajo demanda la contraseña de la red actual desde Windows (`netsh`) o desde el router Hitron autenticado, y genera un código QR local para conectar teléfonos. Nunca se guarda en SQLite ni reportes.
- **Integración de router global:** TR-064 genérico con validación real de credenciales (Basic/Digest), Hitron/CHITA con endpoints locales `/1/Device/Hosts`, `/1/Device/WiFi/Client`, `/1/Device/WiFi/SSIDs` y `/1/Device/WiFi/AccessControl`, **Huawei ONT** con login clásico `GetRandCount.asp` + `login.cgi` (modo `AMCLARO`), y detección de **paneles web genéricos** con inicio de sesión por formulario HTML o HTTP Basic/Digest. Gestiona la sesión en memoria (inicio, último uso, caducidad, re-login automático y cierre de sesión) e importación de listas DHCP.
- **Bloqueo y desbloqueo real en router:** usa control de acceso Wi-Fi (`Block Listed`/`Allow Listed`) o pausa/reanudación de Internet por host, con confirmación por relectura del estado del router. El botón “Desbloquear en router” revierte el bloqueo real.
- **Acciones de seguridad:** bloqueo real en router cuando la API lo permite; guía y generación segura para cambiar la contraseña Wi-Fi.
- **Precisión opcional:** Nmap y Npcap/Scapy se detectan y se usan si están instalados.
- **Speedtest oficial:** CLI de Ookla para Windows con descarga autorizada desde la fuente oficial; fallback nativo identificado.
- **Prueba de calidad de video:** mide descarga sostenida, peor ventana de 1 s, latencia bajo carga, jitter, subida y estado Wi-Fi para estimar hasta qué calidad de streaming puede soportar la red, con escalera de 360p a 4K HDR premium, animación interactiva de sondeo de calidad, indicador de videollamada, advertencias y historial.
- Nombre personalizado persistente por MAC/identidad para equipos que no publican su nombre, independiente de la autorización.
- Confianza ponderada con evidencia auditable para cada clasificación.
- Detección de MAC aleatoria/privada, conflictos y dispositivos nuevos.
- Inventario de confianza SQLite: autorizar, vincular identidades, bloquear y crear línea base.

### Panel web

- **Resumen**: botón de escaneo, progreso en tiempo real, radar, KPIs de red, tarjeta de red, test de velocidad, tráfico en vivo y tabla de dispositivos.
- **Dispositivos**: búsqueda, filtros, ordenación, ficha técnica, diagnóstico de nombres, evidencia, puertos, servicios, vinculación de identidades y acciones de confianza.
- **Wi-Fi**: conexión actual, SSID, BSSID, banda, canal, RSSI, seguridad, velocidad de enlace, redes cercanas, ocupación de canales, contraseña bajo demanda y código QR para conectar.
- **Velocidad**: Speedtest.net con bajada, subida, ping, jitter, proveedor, servidor e historial.
- **Video**: prueba de capacidad sostenida para streaming, escalera de calidad soportada, diagnóstico Wi-Fi, recomendaciones e historial.
- **Historial**: escaneos anteriores y evolución de la velocidad.
- **Ajustes**: línea base, catálogo OUI, exportaciones y diagnóstico.
- **PWA instalable**: manifest, service worker sin caché de `/api`, ventana nativa, permisos de red local/notificaciones/almacenamiento y diagnóstico Wi-Fi.

El panel se llama **Scan WiFi JoshBen** y se ejecuta solo en `127.0.0.1` por defecto.

## Inicio rápido

### Requisitos

- Python 3.11 o superior.
- Windows, Linux o macOS.
- Node.js solo si vas a recompilar la interfaz (los assets compilados ya están incluidos).

### Instalación

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

En Linux/macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
```

### Abrir el panel

Doble clic en `abrir-panel.bat`, o desde PowerShell:

```powershell
.\scanwifi.ps1 ui
```

o:

```powershell
scanwifi ui
```

Se abre `http://127.0.0.1:8765` en el navegador. Opciones:

```powershell
.\scanwifi.ps1 ui --port 8765 --no-browser
.\scanwifi.ps1 ui --db data/scanwifi.db
```

### Versión Windows: PWA nativa e instalador (rama `instal_windows`)

La rama `instal_windows` incluye dos formas de instalar la aplicación en Windows 10/11 x64 sin necesitar Python instalado:

- **Instalador PWA (`instaladorwindows`)**: recomendado y compatible con Smart App Control. Usa el runtime oficial firmado de Python 3.12 y Microsoft Edge para instalar Scan WiFi JoshBen como PWA en ventana nativa, con backend bajo demanda (sin inicio automático ni procesos en reposo), permisos explícitos, iconos, accesos directos, protocolo `scanwifi://` y desinstalador. Incluye instaladores únicos autocontenidos: `instaladorwindows\msi\ScanWiFiJoshBen-Setup-0.7.0.msi` (compatible con Smart App Control activo) y `instaladorwindows\exe\ScanWiFiJoshBen-Setup-0.7.0.exe` (para equipos sin esa política o firmado).
- **Instalador `.exe` clásico y ZIP portable (`dist/`)**: para equipos sin Smart App Control; requiere firma de código con un certificado reconocido para equipos con esa política activa.

```powershell
git switch instal_windows
.\scripts\build_instaladorwindows.ps1
.\instaladorwindows\Instalar-ScanWiFi.cmd
```

Consulta [Guía del instalador Windows PWA](docs/instalador-windows-pwa.md) y [Guía de la versión Windows `.exe`](docs/windows-exe.md).

## Flujo recomendado

1. Abre el panel con `.\scanwifi.ps1 ui`.
2. Pulsa **Escanear red ahora**.
3. Revisa los dispositivos y su evidencia en **Dispositivos**.
4. Autoriza tus equipos conocidos: uno a uno o con **Crear línea base**.
5. Pulsa **Test de velocidad** para medir tu conexión.
6. A partir de ese momento, cualquier MAC nueva se marcará como `NO RECONOCIDO` para que decidas si es un equipo tuyo, un invitado o un intruso. Solo `Bloquear` lo convierte en `INTRUSO`.

## Nombres de dispositivos

El panel intenta obtener el nombre real desde todas las fuentes disponibles:

| Fuente | Ejemplo | Prioridad |
| :--- | :--- | :--- |
| mDNS / Bonjour | `ChavLau`, `Sala de estar`, `TV Box Sala` | Muy alta |
| SSDP / UPnP | `CHITA3`, `[LG] webOS TV` | Alta |
| Router / DHCP | hostname real de la lista de clientes | Alta |
| SNMP | `sysName` del router, NAS o impresora | Alta |
| NetBIOS / LLMNR | `TIC-MCHAVEZ`, `DESKTOP-CASA` | Alta |
| Nmap | PTR/hostname descubierto | Media |
| DNS inverso | `JB`, `iPhone-de-Ana` | Media |
| Título HTTP local | Panel de router, impresora o NAS | Media |
| Nombre personalizado | El que escribas en la ficha | Máxima |

Los nombres genéricos como `WPS Access Point`, `Unspecified`, `Iniciar sesión`, direcciones MAC o UUID se descartan automáticamente.

Si un dispositivo no publica su nombre —frecuente en teléfonos con MAC privada— la ficha mostrará **“Nombre no expuesto”** y toda la evidencia disponible. No se inventa un nombre a partir de la IP, la marca o el tipo.

### Diagnóstico de nombres

La ficha de cada dispositivo muestra una tabla por protocolo con el resultado real de la última consulta:

- **Nombre real:** el protocolo devolvió un nombre utilizable.
- **Respuesta genérica:** respondió algo como `Android`, `unknown` o un servicio sin nombre; se muestra para que sepas que hubo respuesta, pero se descarta como nombre visible.
- **Sin respuesta:** el protocolo fue consultado y no devolvió nombre.
- **No consultado:** ese protocolo no aplica o no se ejecutó en ese escaneo.
- **Error:** el sondeo falló y se muestra el motivo.

El botón **Resolver nombres ahora** consulta bajo demanda mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR, DNS inverso, SNMP y HTTP solo para ese dispositivo, sin inventar datos.

### Identidades multi-MAC

Si un teléfono cambió su MAC privada:

1. Abre la ficha del dispositivo nuevo (`NO RECONOCIDO`).
2. En **Vincular a un equipo conocido**, elige la identidad autorizada del mismo teléfono.
3. Pulsa **Vincular y autorizar**.

La nueva MAC comparte nombre, propietario, autorización y bloqueo con las demás MAC de la identidad. Si el teléfono vuelve a rotar su MAC, repite el vínculo con la nueva.

### Validación por presencia

1. Abre **Dispositivos → Validar por presencia**.
2. El panel monitoriza cada IP/IPv6 con ICMP/TCP.
3. Apaga el Wi-Fi del dispositivo desconocido.
4. Cuando aparezca como **Desaparecido**, selecciónalo.
5. Escribe el nombre exacto que reconoces y pulsa **Guardar nombre**.
6. Enciende de nuevo el Wi-Fi y confirma que reaparece.

Así puedes vincular un teléfono que oculta su nombre sin instalar nada en él.

### Router, inicio de sesión y bloqueo real

- **TR-064:** estándar para routers compatibles; valida las credenciales con una llamada real (Basic o Digest) antes de marcar la sesión como activa y lee hostname, MAC, IP, interfaz y estado.
- **Hitron/CHITA3.1:** detección de modelo y firmware por la API local; lectura real de `/1/Device/Hosts`, `/1/Device/WiFi/Client` y `/1/Device/WiFi/SSIDs` tras el login local. El login se confirma consultando un endpoint autenticado antes de dar la sesión por válida.
- **Huawei ONT:** detecta el panel web de equipos como el HG8145X6-10 (`ProductName`, `CfgMode`, campos `txt_Username`/`txt_Password`) y realiza el login clásico de `AMCLARO`: token de `/asp/GetRandCount.asp`, cookie `Cookie=body:Language:english:id=-1` y `POST /login.cgi` con contraseña Base64. Hace **un solo intento por acción del usuario** para no activar el bloqueo por intentos fallidos del router. Los modos que usan PBKDF2/SHA256 se informan como no compatibles.
- **Panel web genérico:** detecta el panel de administración en la puerta de enlace o en una URL local indicada, identifica el formulario de acceso y admite login por formulario HTML (incluidos campos ocultos/CSRF) o desafío HTTP Basic/Digest. Solo usa las credenciales escritas por el usuario; no prueba contraseñas por defecto ni hace fuerza bruta. Los formularios con cifrado JavaScript propietario se informan como no compatibles en lugar de adivinarse.
- **Sesión en memoria:** muestra si la sesión está activa, el método de login, inicio y último uso. Si el router caduca la sesión, la app intenta un único re-login automático con las credenciales aún en memoria y avisa si falla. **Cerrar sesión** borra credenciales y cookies del servidor.
- **Límites de seguridad del login genérico:** solo se envían credenciales por POST al mismo host local del panel; se rechazan formularios con acción externa, formularios GET y redirecciones a otros hosts. Las credenciales y cookies nunca se guardan en disco.
- **Importación:** pega JSON/CSV con MAC, IP y hostname desde cualquier router sin API. El panel genérico no inventa una lista de clientes si el router no expone una API compatible.
- **Bloqueo real en router:** tras conectar las credenciales locales, el panel detecta control de acceso Wi-Fi (`/1/Device/WiFi/AccessControl`) y pausa de Internet (`/1/Device/Hosts/Pause`). Solo muestra éxito si el router confirma el cambio al releer su estado.
- **Desbloqueo real en router:** en la ficha del dispositivo bloqueado aparece **Desbloquear en router**; revierte la regla Wi-Fi o reanuda Internet y actualiza el inventario local.
- **Bloquear en inventario:** el botón “Bloquear en inventario” solo marca el estado local; no expulsa al dispositivo de la red.
- **Cambio de contraseña Wi-Fi:** flujo guiado con WPA3/WPA2-AES, WPS desactivado y nueva línea base. El panel no cambia la contraseña silenciosamente.

## Modos de escaneo

| Modo | Uso | Comportamiento |
| :--- | :--- | :--- |
| `Rápido` | Vistazo general | Descubrimiento esencial sin sondeo de puertos. |
| `Completo` | Uso diario | ARP + ICMP + TCP, puertos, mDNS/SSDP/WSD, NetBIOS, SNMP y OUI. |
| `Profundo` | Máxima precisión | Ventanas más largas, mayor concurrencia y sondeo extendido. |

## Comandos CLI

| Objetivo | PowerShell | Con `scanwifi` instalado |
| :--- | :--- | :--- |
| Abrir panel web | `.\scanwifi.ps1 ui` | `scanwifi ui` |
| Escanear red | `.\scanwifi.ps1 scan` | `scanwifi scan` |
| Escanear ordenado por SO | `.\scanwifi.ps1 scan --sort os` | `scanwifi scan --sort os` |
| Ver intrusos | `.\scanwifi.ps1 scan --intruders` | `scanwifi scan --intruders` |
| Crear línea base | `.\scanwifi.ps1 baseline` | `scanwifi baseline` |
| Autorizar dispositivo | `.\scanwifi.ps1 trust 192.168.1.25 --alias "TV Sala"` | `scanwifi trust ...` |
| Asignar nombre exacto | `.\scanwifi.ps1 name 192.168.1.25 "TV Sala"` | `scanwifi name ...` |
| Inspeccionar evidencia | `.\scanwifi.ps1 inspect 192.168.1.25` | `scanwifi inspect 192.168.1.25` |
| Monitoreo continuo | `.\scanwifi.ps1 watch --interval 60` | `scanwifi watch --interval 60` |
| Exportar reporte | `.\scanwifi.ps1 scan --export reporte.csv` | `scanwifi scan --export reporte.csv` |
| Actualizar OUI | `.\scanwifi.ps1 oui-update` | `scanwifi oui-update` |

## API local

La API se sirve en `http://127.0.0.1:8765/api` y la documentación interactiva en `/api/docs`.

| Grupo | Endpoints |
| :--- | :--- |
| Estado | `GET /api/health`, `GET /api/system` |
| Red | `GET /api/network`, `GET /api/wifi`, `POST /api/wifi/credentials`, `GET /api/network/traffic` |
| Escaneo | `POST /api/scan`, `GET /api/scan/{id}`, `GET /api/scan/{id}/events`, `POST /api/scan/{id}/cancel` |
| Reportes | `GET /api/scans/latest`, `GET /api/scans`, `GET /api/scans/{id}` |
| Dispositivos | `GET /api/devices/{ip_o_mac}`, `POST /api/devices/{id}/trust` (acepta `link_to_mac`), `PUT /api/devices/{id}/alias`, `POST /api/devices/{id}/resolve-name`, `POST /api/devices/{id}/block`, `DELETE /api/devices/{id}` |
| Identidades | `GET /api/identities` |
| Validación | `POST /api/validation/start?duration=180`, `GET /api/validation/{id}`, `POST /api/validation/{id}/stop` |
| Router | `GET /api/router`, `POST /api/router/configure`, `POST /api/router/refresh`, `POST /api/router/logout`, `POST /api/router/import`, `POST /api/router/block`, `POST /api/router/unblock` |
| Inventario | `POST /api/baseline` |
| Velocidad | `POST /api/speedtest`, `GET /api/speedtest/{id}`, `GET /api/speedtest/{id}/events`, `GET /api/speedtest/latest`, `GET /api/speedtest/history`, `GET /api/speedtest/engine`, `POST /api/speedtest/install-cli` |
| Video | `POST /api/video-test`, `GET /api/video-test/{id}`, `GET /api/video-test/{id}/events`, `POST /api/video-test/{id}/cancel`, `GET /api/video-test/latest`, `GET /api/video-test/history` |
| Exportación | `GET /api/export?format=csv\|json\|md` |
| Catálogo | `POST /api/oui/update` |

El progreso del escaneo se transmite por Server-Sent Events (SSE) y el frontend tiene un fallback de polling.

## Test de velocidad

- Proveedor: **Speedtest.net (Ookla)**.
- Motor preferido: **CLI oficial de Ookla** para Windows x64, descargado desde `install.speedtest.net` solo tras aceptar la licencia.
- Si el CLI no está instalado o falla, se usa el motor nativo de respaldo y se identifica como tal en el resultado.
- El resultado incluye herramienta, versión, servidor, ISP, IP pública, latencia, jitter, bajada, subida, pérdida de paquetes cuando está disponible, latencia bajo carga y datos usados.
- El CLI oficial usa un único servidor, igual que su cliente de referencia; la web de Speedtest puede usar varios servidores. El panel declara el motor para que la comparación sea justa.
- El test consume datos: se ejecuta solo cuando el usuario pulsa el botón. En conexiones rápidas el CLI oficial puede transferir cientos de MB por prueba; el panel muestra `data_used_mb` y el modo nativo puede consumir menos.
- Se guarda historial en SQLite y se muestra en la gráfica.
- No se inventa una velocidad por dispositivo: eso requiere router/AP o agentes instalados.

## Prueba de calidad de video

La vista **Video** ejecuta una prueba real contra un servidor Speedtest cercano usando tráfico HTTP:

- Latencia en reposo y percentil 95, jitter.
- Descarga sostenida con 4 flujos y muestreo por segundo para calcular velocidad sostenida, pico y peor ventana.
- Latencia bajo carga durante la descarga para detectar bufferbloat/congestión.
- Subida sostenida para videollamadas y transmisión en vivo.
- Estado Wi-Fi: SSID, banda, canal, señal, RSSI, enlace y redes interferentes.

Con eso evalúa una escalera conservadora: SD 360p, SD 480p, HD 720p, Full HD 1080p, Full HD alta tasa, QHD 1440p, 4K UHD, 4K HDR y 4K HDR premium. Cada nivel indica **Soportado con margen**, **Soportado**, **Al límite** o **No soportado** según velocidad sostenida y peor ventana. También calcula estabilidad 0–100, confianza y calidad para videollamada.

La prueba consume datos reales (se muestra `data_used_mb`), puede cancelarse y no inventa pérdida de paquetes. La calidad máxima es una estimación técnica, no una certificación de Netflix/YouTube: depende también del CDN, códec, DRM, plan y dispositivo.

## Precisión y límites reales

El motor mejora la detección con ARP/NDP, ICMP/TCP, mDNS/SSDP/WSD, DHCP y router, pero hay límites físicos:

- Un equipo con aislamiento de clientes en el router no puede verse desde otro cliente.
- Dispositivos apagados, suspendidos o en una VLAN distinta pueden no aparecer.
- La banda por dispositivo remoto solo se conoce si el router la expone; el PC no puede verla por sí solo.
- iPhone/Android pueden usar MAC privada rotatoria y ocultar el nombre.
- El test de velocidad y la prueba de video miden Internet desde este equipo, no el consumo individual de cada dispositivo.
- La prueba de video mide la capacidad sostenida en ese momento; otros equipos, habitaciones o la congestión del CDN pueden dar resultados distintos.
- Algunos firewalls bloquean ICMP/NetBIOS; el escaneo profundo activa más rutas de detección.
- El login de panel web genérico no puede resolver formularios con cifrado JavaScript propietario; en ese caso lo informa como no compatible. En HTTPS local acepta certificados autofirmados porque es habitual en routers domésticos y solo se conecta a direcciones locales/privadas.
- El adaptador Huawei ONT cubre el flujo clásico `AMCLARO` (`login.cgi` con contraseña Base64) y no expone una lista de clientes; los modos PBKDF2/SHA256 se informan como no compatibles. No hace reintentos automáticos de contraseña para evitar el bloqueo del router.
- El bloqueo MAC puede ser evadido con MAC privada; cambiar la contraseña Wi-Fi es más fuerte.
- Nmap/Npcap y el CLI oficial de Ookla son opcionales/descargables y no se instalan silenciosamente.

El panel muestra la evidencia y “Nombre no expuesto” cuando no hay dato real, en lugar de inventarlo.

## Seguridad

- El panel escucha en `127.0.0.1` por defecto.
- No incluye autenticación remota. No lo expongas a Internet.
- Si usas `--host 0.0.0.0`, el CLI muestra una advertencia.
- Las peticiones de descubrimiento están limitadas a la subred privada local.
- Los descriptores UPnP/WSD tienen límites de tamaño y bloqueo de `DOCTYPE`/`ENTITY`.
- Las credenciales del router se mantienen solo en memoria del servidor local; no se guardan en SQLite, reportes ni git. Las cookies de sesión del router viven únicamente en el cliente HTTP en memoria y se descartan al cerrar sesión o salir.
- El login de panel web genérico solo usa las credenciales introducidas por el usuario, envía por POST al mismo host local, rechaza formularios GET y acciones/redirecciones externas, y no prueba contraseñas por defecto ni realiza fuerza bruta.
- El bloqueo real, el desbloqueo real y el cambio de contraseña requieren una API compatible y confirmación explícita.
- La contraseña Wi-Fi se devuelve solo al pulsar explícitamente el botón, con cabeceras `no-store`, sin guardarse en SQLite, reportes ni logs.
- El QR contiene la contraseña Wi-Fi; se genera localmente y se limpia de la pantalla al pulsar “Ocultar”.
- El modo presencia solo sondea IPs de la red local.
- La consulta de IP pública/proveedor es explícita mediante el botón **Consultar IP pública**; abrir el panel no contacta servicios externos automáticamente.

## Firma de código y privacidad

- Política de firma de código: [docs/code-signing-policy.md](docs/code-signing-policy.md).
  - **Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).**
- Política de privacidad: [docs/privacy.md](docs/privacy.md).
- El workflow [`.github/workflows/release-signpath.yml`](.github/workflows/release-signpath.yml) compila los instaladores desde un tag, solicita la firma del `.exe` a SignPath (cuando las variables y el token están configurados), verifica la firma y publica la release.
- Guía de solicitud, secretos, variables y configuración de SignPath: [docs/signpath-application.md](docs/signpath-application.md).
- Mientras no haya firma de SignPath, en Windows con Smart App Control se usa el instalador `.msi` de `instaladorwindows\msi\` o `instaladorwindows\Instalar-ScanWiFi.cmd`.

## Desarrollo

### Frontend

```powershell
npm --prefix frontend install
npm --prefix frontend run dev
```

El servidor de desarrollo de Vite usa `http://127.0.0.1:5173` y redirige `/api` a `http://127.0.0.1:8765`.

Compilar los assets que sirve FastAPI:

```powershell
npm --prefix frontend run typecheck
npm --prefix frontend run build
```

Salida: `src/scanwifi/web/static/`.

### Backend

```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
```

### Arquitectura

```text
React + TypeScript (Vite)
        │ HTTP / SSE
        ▼
FastAPI local (127.0.0.1:8765)
        ├── ScanJobManager ──► ScanOrchestrator
        ├── WifiInfoService ──► netsh / nmcli
        ├── SpeedTestService ──► Speedtest.net
        ├── TrafficMonitor ──► psutil
        └── SQLite (dispositivos, escaneos, velocidad)
```

Documentación adicional:

- [Arquitectura del sistema](docs/architecture.md)
- [Fingerprinting y clasificación](docs/fingerprinting.md)
- [Guía de uso y CLI](docs/usage-guide.md)
- [Detección de intrusos](docs/intruder-detection.md)
- [Desarrollo y pruebas](docs/development.md)
- [Instalador Windows PWA](docs/instalador-windows-pwa.md)
- [Versión Windows `.exe`](docs/windows-exe.md)
- [Política de firma de código](docs/code-signing-policy.md)
- [Política de privacidad](docs/privacy.md)
- [Solicitud de firma en SignPath](docs/signpath-application.md)

## Solución de problemas

- **No aparecen redes cercanas:** Windows puede requerir permiso de ubicación. Actívalo en Configuración → Privacidad → Ubicación.
- **El escaneo tarda:** usa modo Rápido o desactiva el sondeo de puertos desde el CLI (`--no-ports`).
- **IP pública o ISP no disponible:** el equipo no tiene salida a Internet o Speedtest.net está bloqueado.
- **Puerto 8765 ocupado:** usa `scanwifi ui --port 8766`.
- **Mejor identificación de fabricantes:** ejecuta `scanwifi oui-update` o usa el botón en Ajustes.
- **Más precisión L2:** instala Npcap y el extra opcional `pip install -e ".[l2]"`.
- **Windows bloquea el `.exe` (Smart App Control):** el ejecutable debe estar firmado con un certificado de código reconocido; consulta [la guía Windows](docs/windows-exe.md). Mientras tanto se puede usar la versión Python/CLI.

## Licencia

MIT. Consulta [LICENSE](LICENSE), [la política de firma de código](docs/code-signing-policy.md) y [la política de privacidad](docs/privacy.md).
