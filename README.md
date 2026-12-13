# ScanWiFi

Herramienta modular en Python para auditoria de red local, identificacion multi-protocolo de dispositivos (sistema operativo, marca, modelo y categoria) y deteccion de intrusos mediante inventario de confianza persistente.

## Capacidades principales

- **Descubrimiento hibrido L2/L3:** deteccion automatica de interfaz activa, puerta de enlace y subred CIDR, combinando sondeo asincrono TCP/ICMP para activar dispositivos en reposo con lectura de tabla ARP del sistema y soporte opcional de Scapy/Npcap.
- **Fingerprinting multi-protocolo:** correlacion de senales de IEEE OUI (con deteccion de MAC aleatoria/LAA), mDNS/Zeroconf, SSDP/UPnP XML, NetBIOS NBSTAT, DNS inverso, puertos TCP de alta senal, banners de servicio y TTL.
- **Clasificacion ordenada:** agrupa u ordena los dispositivos detectados por estado de confianza, sistema operativo (`Android`, `iOS`, `Windows`, `Linux`, `macOS`, `Embebido/RTOS`), tipo de dispositivo (`Telefono`, `Tablet`, `PC/Laptop`, `Smart TV`, `TV Box/Streaming`, `Impresora`, `Router/AP`, `IoT/Domotica`, `Consola`, `Camara IP`), marca y modelo.
- **Control de intrusos:** base de datos local en SQLite para construir una linea base de dispositivos reales autorizados, detectar anomalias de perfil y ejecutar monitoreo continuo en consola.
- **Exportacion auditable:** generacion de reportes en formato JSON, CSV y Markdown.

## Inicio rapido

### Requisitos

- Python 3.11 o superior.
- Sistema operativo Windows, Linux o macOS en red local IPv4.

### Instalacion

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

En Linux/macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
```

## Comandos de ejecucion facil

El proyecto incluye lanzadores directos en la raiz (`scanwifi.ps1` para PowerShell y `scanwifi.bat` para CMD) que invocan automaticamente el entorno virtual `.venv`, ademas del comando `scanwifi` dentro del entorno activado.

| Objetivo | PowerShell (sin activar venv) | Con venv activado / Modulo |
| :--- | :--- | :--- |
| Escanear red (intrusos primero) | `.\scanwifi.ps1 scan` | `scanwifi scan` |
| Escanear ordenado por Sistema Operativo | `.\scanwifi.ps1 scan --sort os` | `scanwifi scan --sort os` |
| Escanear ordenado por Tipo de dispositivo | `.\scanwifi.ps1 scan --sort type` | `scanwifi scan --sort type` |
| Ver solo posibles intrusos | `.\scanwifi.ps1 scan --intruders` | `scanwifi scan --intruders` |
| Crear inventario base inicial | `.\scanwifi.ps1 baseline` | `scanwifi baseline` |
| Autorizar un dispositivo puntual | `.\scanwifi.ps1 trust 192.168.1.25 --alias "TV Sala"` | `scanwifi trust 192.168.1.25 --alias "TV Sala"` |
| Inspeccionar evidencia tecnica de una IP | `.\scanwifi.ps1 inspect 192.168.1.25` | `scanwifi inspect 192.168.1.25` |
| Monitoreo continuo cada 60 segundos | `.\scanwifi.ps1 watch --interval 60` | `scanwifi watch --interval 60` |
| Exportar reporte a CSV / JSON / MD | `.\scanwifi.ps1 scan --export reporte.csv` | `scanwifi scan --export reporte.csv` |
| Actualizar catalogo extendido OUI | `.\scanwifi.ps1 oui-update` | `scanwifi oui-update` |

## Flujo recomendado de validacion de red

1. Ejecuta `.\scanwifi.ps1 baseline` en un momento en que solo tus dispositivos conocidos esten conectados, y confirma uno a uno los equipos reales.
2. Ejecuta `.\scanwifi.ps1 scan --sort os` o `.\scanwifi.ps1 scan --sort type` para verificar el listado completo por sistema operativo, marca, modelo y categoria.
3. Si aparece un dispositivo marcado como `INTRUSO`, ejecuta `.\scanwifi.ps1 inspect <IP>` para revisar puertos abiertos, mDNS, UPnP y fabricante antes de decidir si lo autorizas con `trust` o lo investigas en tu router.

## Documentacion tecnica (subdocumentos)

- [Arquitectura del sistema](docs/architecture.md): diseno por capas, contratos de extensibilidad y flujo asincrono.
- [Motor de fingerprinting y clasificacion](docs/fingerprinting.md): protocolos utilizados, manejo de MAC aleatoria y sistema de puntuacion.
- [Guia de uso y referencia CLI](docs/usage-guide.md): detalle completo de comandos, opciones de ordenamiento y exportacion.
- [Deteccion de intrusos e inventario](docs/intruder-detection.md): estados de confianza, esquema SQLite, politica LAA y modo `watch`.
- [Guia de desarrollo y pruebas](docs/development.md): configuracion local, pruebas unitarias, tipado estricto y convenciones.
