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
- Resolución de nombres exactos desde mDNS/Bonjour, SSDP/UPnP, NetBIOS, LLMNR, SNMP, DNS inverso, hostname local y títulos HTTP.
- Filtro de nombres genéricos (`WPS Access Point`, `Unspecified`, `Iniciar sesión`, MAC/UUID) para no mostrar etiquetas inútiles.
- Nombre personalizado persistente por MAC para equipos que no publican su nombre, independiente de la autorización.
- Confianza ponderada con evidencia auditable para cada clasificación.
- Detección de MAC aleatoria/privada, conflictos y dispositivos nuevos.
- Inventario de confianza SQLite: autorizar, bloquear y crear línea base.

### Panel web

- **Resumen**: botón de escaneo, progreso en tiempo real, radar, KPIs de red, tarjeta de red, test de velocidad, tráfico en vivo y tabla de dispositivos.
- **Dispositivos**: búsqueda, filtros, ordenación, ficha técnica, evidencia, puertos, servicios y acciones de confianza.
- **Wi-Fi**: conexión actual, SSID, BSSID, banda, canal, RSSI, seguridad, velocidad de enlace, redes cercanas y ocupación de canales.
- **Velocidad**: Speedtest.net con bajada, subida, ping, jitter, proveedor, servidor e historial.
- **Historial**: escaneos anteriores y evolución de la velocidad.
- **Ajustes**: línea base, catálogo OUI, exportaciones y diagnóstico.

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

## Flujo recomendado

1. Abre el panel con `.\scanwifi.ps1 ui`.
2. Pulsa **Escanear red ahora**.
3. Revisa los dispositivos y su evidencia en **Dispositivos**.
4. Autoriza tus equipos conocidos: uno a uno o con **Crear línea base**.
5. Pulsa **Test de velocidad** para medir tu conexión.
6. A partir de ese momento, cualquier MAC nueva se marcará como `INTRUSO`.

## Nombres de dispositivos

El panel intenta obtener el nombre real desde todas las fuentes disponibles:

| Fuente | Ejemplo | Prioridad |
| :--- | :--- | :--- |
| mDNS / Bonjour | `ChavLau`, `Sala de estar`, `TV Box Sala` | Muy alta |
| SSDP / UPnP | `CHITA3`, `[LG] webOS TV` | Alta |
| SNMP | `sysName` del router, NAS o impresora | Alta |
| NetBIOS / LLMNR | `TIC-MCHAVEZ`, `DESKTOP-CASA` | Alta |
| DNS inverso | `JB`, `iPhone-de-Ana` | Media |
| Título HTTP local | Panel de router, impresora o NAS | Media |
| Nombre personalizado | El que escribas en la ficha | Máxima |

Los nombres genéricos como `WPS Access Point`, `Unspecified`, `Iniciar sesión`, direcciones MAC o UUID se descartan automáticamente.

Si un dispositivo no publica su nombre —frecuente en teléfonos con MAC privada— la ficha mostrará **“El dispositivo no expone su nombre”**. Escribe un nombre exacto y pulsa **Guardar nombre**: se guarda por MAC y aparecerá en todos los escaneos futuros.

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
| Red | `GET /api/network`, `GET /api/wifi`, `GET /api/network/traffic` |
| Escaneo | `POST /api/scan`, `GET /api/scan/{id}`, `GET /api/scan/{id}/events`, `POST /api/scan/{id}/cancel` |
| Reportes | `GET /api/scans/latest`, `GET /api/scans`, `GET /api/scans/{id}` |
| Dispositivos | `GET /api/devices/{ip_o_mac}`, `POST /api/devices/{id}/trust`, `PUT /api/devices/{id}/alias`, `POST /api/devices/{id}/block`, `DELETE /api/devices/{id}` |
| Inventario | `POST /api/baseline` |
| Velocidad | `POST /api/speedtest`, `GET /api/speedtest/{id}`, `GET /api/speedtest/{id}/events`, `GET /api/speedtest/latest`, `GET /api/speedtest/history` |
| Exportación | `GET /api/export?format=csv\|json\|md` |
| Catálogo | `POST /api/oui/update` |

El progreso del escaneo se transmite por Server-Sent Events (SSE) y el frontend tiene un fallback de polling.

## Test de velocidad

- Proveedor: **Speedtest.net (Ookla)**.
- Obtiene IP pública, proveedor de Internet y servidores cercanos.
- Mide latencia, jitter, bajada y subida.
- Guarda cada resultado en SQLite y lo muestra en el historial.
- Consume datos: se ejecuta solo cuando el usuario pulsa el botón.
- Método:
  - Selección del servidor más cercano.
  - Ping con calentamiento previo de conexión y medición TCP/HTTP.
  - Bajada con 4 flujos paralelos durante 7 segundos.
  - Subida con 3 flujos paralelos de 1 MB.
  - Los resultados se guardan automáticamente.

## Precisión y límites reales

El motor mejora la detección con un barrido completo de la subred y múltiples protocolos, pero hay límites físicos:

- Un equipo con aislamiento de clientes en el router no puede verse desde otro cliente.
- Dispositivos apagados, suspendidos o en una VLAN distinta no aparecen.
- La banda por dispositivo remoto (2.4/5/6 GHz) **no se puede conocer desde un PC**; solo la banda del equipo local y de la red. Para banda por dispositivo se necesita acceso a la tabla de clientes del router.
- El test de velocidad mide Internet desde este equipo, no el consumo individual de cada dispositivo.
- Algunos firewalls bloquean ICMP/NetBIOS; el escaneo profundo activa más rutas de detección.

El panel muestra información no detectable como tal, en lugar de inventarla.

## Seguridad

- El panel escucha en `127.0.0.1` por defecto.
- No incluye autenticación remota. No lo expongas a Internet.
- Si usas `--host 0.0.0.0`, el CLI muestra una advertencia.
- Las peticiones de descubrimiento están limitadas a la subred privada local.
- Los descriptores UPnP/WSD tienen límites de tamaño y bloqueo de `DOCTYPE`/`ENTITY`.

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

## Solución de problemas

- **No aparecen redes cercanas:** Windows puede requerir permiso de ubicación. Actívalo en Configuración → Privacidad → Ubicación.
- **El escaneo tarda:** usa modo Rápido o desactiva el sondeo de puertos desde el CLI (`--no-ports`).
- **IP pública o ISP no disponible:** el equipo no tiene salida a Internet o Speedtest.net está bloqueado.
- **Puerto 8765 ocupado:** usa `scanwifi ui --port 8766`.
- **Mejor identificación de fabricantes:** ejecuta `scanwifi oui-update` o usa el botón en Ajustes.
- **Más precisión L2:** instala Npcap y el extra opcional `pip install -e ".[l2]"`.

## Licencia

MIT.
