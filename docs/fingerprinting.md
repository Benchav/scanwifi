# Motor de Fingerprinting y Clasificacion

Identificar con precision si un dispositivo es un telefono `iOS`, `Android`, un equipo `Windows`, un servidor `Linux`, una `Impresora`, un `Smart TV` o un `TV Box` requiere combinar multiples fuentes de evidencia. Ningun protocolo individual cubre todo el espectro de fabricantes.

## Colectores y senales extraidas

### 1. IEEE OUI y deteccion de MAC aleatoria (`oui_collector.py`)
- Consulta los primeros 3 octetos de la direccion MAC contra una base integrada de fabricantes y, si existe, contra el cache extendido generado por `scanwifi oui-update` (`data/oui_cache.json`).
- Evalua el bit **LAA (Locally Administered Address)** (`octet_0 & 0x02`). Cuando esta activo, marca `mac_randomized = True` e indica `(LAA)` en el reporte, evitando falsos positivos de fabricante desconocido tipicos de iOS 14+, Android 10+ y Windows 11.

### 2. mDNS / DNS-SD (`mdns_collector.py`)
Escucha anuncios Bonjour/Zeroconf en la subred local para extraer nombres reales y modelos exactos desde registros TXT:
- **Apple (`_apple-mobdev2`, `_airplay`, `_raop`, `_companion-link`):** captura codigos internos como `iPhone15,2` o `AppleTV11,1` y los traduce mediante `APPLE_MODEL_PREFIXES` (`iPhone 14 Pro`, `iPad`, `MacBook Pro`, `Apple TV`).
- **Google Cast / Android TV (`_googlecast`, `_androidtvremote2`):** extrae claves `md` (modelo como `Chromecast`, `Mi Box S`) y `fn` (nombre amigable como `TV Sala`).
- **Impresoras (`_ipp`, `_ipps`, `_printer`, `_pdl-datastream`):** extrae `ty`, `usb_MFG` y `usb_MDL`.

### 3. SSDP / UPnP (`ssdp_collector.py`)
Envia paquetes multicast `M-SEARCH` a `239.255.255.250:1900`, obtiene la URL `LOCATION` del descriptor XML del dispositivo y extrae:
- `<manufacturer>` (ej. `LG Electronics`, `Samsung Electronics`, `TP-Link`).
- `<modelName>` y `<modelNumber>` (ej. `OLED55C2PSA`).
- `<friendlyName>`, `<deviceType>` (`MediaRenderer`, `InternetGatewayDevice`, `Printer`) y `<UDN>`.

### 4. NetBIOS NBSTAT, LLMNR, mDNS PTR y rDNS (`netbios_dns_collector.py`)
Envia consultas UDP puerto `137` (Node Status Request), consultas directas unicast LLMNR (`5355`) y mDNS PTR (`5353`) para `<ip_inversa>.in-addr.arpa`, ademas de resolucion DNS inversa (`PTR`), obteniendo nombres reales de equipos Windows, Samba, macOS y moviles.

### 5. WS-Discovery (`ws_discovery_collector.py`) y SNMP (`snmp_collector.py`)
- **WS-Discovery (UDP multicast `3702`):** detecta impresoras WSD, equipos Windows y camaras IP ONVIF.
- **SNMPv1 (`public`, UDP `161`):** consulta los OIDs `sysDescr` y `sysName` en impresoras de red, switches y routers para extraer modelo y firmware sin dependencias pesadas.

### 6. Sondeo de puertos TCP, banners, titulos HTTP y TTL (`port_banner_collector.py`)
Evalua puertos de alta senal con tiempos de espera cortos (`0.45s`):
- `62078` (Apple `lockdownd`): indicador fuerte de dispositivo movil iOS.
- `3389` (RDP), `5985` (WinRM), `5357` (WSDAPI), `445` (SMB): indicadores de Windows.
- `5555` (Android ADB), `8008`/`8009` (Google Cast): indicadores de Android TV / TV Box / Chromecast.
- `9100` (JetDirect), `631` (IPP), `515` (LPD): indicadores de impresora en red.
- `554` (RTSP): indicador de camara IP o NVR.
- `5000`/`5001` (Synology/NAS), `32400` (Plex), `1883` (MQTT) y `548` (AFP): servidores, NAS y domotica.
- `22` (SSH), `80`/`8080`/`8000`/`8081`/`8888`/`9000` (HTTP) y `443`/`5001`/`8443` (HTTPS): extraccion de banners `Server:` y titulos HTML, incluyendo paneles con certificados autofirmados locales.

## Resolucion de nombres exactos

`DeviceClassifier` recibe nombres desde multiples protocolos y los normaliza antes de mostrarlos:

- **mDNS/Bonjour:** servidor `.local`, instancia del servicio y claves TXT `fn`, `name`, `n`, `nickname`.
- **SSDP/UPnP:** `friendlyName` de hasta dos descriptores XML por host.
- **NetBIOS/LLMNR:** nombre de equipo obtenido con reintentos y tiempo de espera ampliado.
- **SNMP:** `sysName`.
- **DNS inverso:** PTR del resolver local.
- **HTTP/HTTPS:** `<title>` del panel web, filtrado contra etiquetas genericas.
- **Sistema local:** hostname real del equipo que ejecuta el escaneo.
- **Router/DHCP:** `HostName`/`FriendlyName` de TR-064 o Hitron; nunca se deduce de la IP.
- **Nmap:** hostname PTR si el binario opcional esta instalado.

`engine/naming.py` puntua cada candidato, elimina duplicados, descarta etiquetas genericas (`WPS Access Point`, `Unspecified`, `Iniciar sesion`, MAC, UUID) y conserva el nombre tecnico por separado del nombre visible.

Si no existe evidencia, `display_name` queda vacio y la UI muestra **Nombre no expuesto**. No se genera `Dispositivo <IP>` ni `Router principal`.

Cada perfil incluye `name_diagnostics`: el resultado por protocolo (`found`, `generic`, `empty`, `skipped`, `error`). Una respuesta generica como `Android` se conserva como evidencia (`generic`) pero no se usa como nombre visible. El endpoint `POST /api/devices/{id}/resolve-name` ejecuta sondeos activos y actualiza `raw_signals`, `name_candidates`, `name_diagnostics` y el nombre visible si aparece evidencia real; nunca reemplaza un alias manual.

Los nombres que el usuario escribe en la ficha se guardan en `device_names` (independiente de `known_devices`) y tienen prioridad absoluta. Esto permite identificar con un nombre exacto a telefonos u otros equipos que no publican ningun nombre en la red.

### Validacion fisica

`PresenceManager` ofrece una alternativa cuando no hay nombre: apagar el Wi-Fi de un dispositivo y observar cual IP desaparece. El sondeo usa ICMP/TCP, no el cache ARP, para no mantener falsos positivos. La UI permite guardar el nombre exacto en ese momento.

## Sistema de puntuacion (Scoring)

`DeviceClassifier` acumula pesos por `OSFamily` y `DeviceCategory` a partir de todas las senales y registra cada contribucion en `DeviceProfile.evidence`:

| Puntaje maximo alcanzado | Nivel de confianza | Significado operativo |
| :--- | :--- | :--- |
| `>= 70` | `Alta` | Evidencia directa de modelo/servicio especifico (mDNS, UPnP o puerto exclusivo). |
| `35 - 69` | `Media` | Coincidencia consistente de puertos, TTL o fabricante OUI. |
| `< 35` | `Baja` | Senales parciales (ej. dispositivo movil en reposo con MAC aleatoria sin servicios activos). |

Para auditar exactamente por que un dispositivo recibio su clasificacion, ejecuta:

```powershell
.\scanwifi.ps1 inspect <IP_O_MAC>
```
