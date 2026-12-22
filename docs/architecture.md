# Arquitectura del Sistema

`scanwifi` esta estructurado bajo una arquitectura modular orientada a contratos (`Protocol` en `src/scanwifi/domain/interfaces.py`), lo que permite agregar nuevos protocolos de recoleccion, motores de descubrimiento, backends de almacenamiento o formatos de exportacion sin modificar el orquestador central.

## Diagrama de flujo y capas

```mermaid
flowchart TD
    UI["React + TypeScript (frontend/)"] --> API["FastAPI local (src/scanwifi/web/app.py)"]
    API --> JOBS["ScanJobManager / SpeedTestJobManager (web/jobs.py)"]
    JOBS --> ORCH["ScanOrchestrator (src/scanwifi/engine/pipeline.py)"]
    ORCH --> NET["Deteccion de Interfaz y Subred (discovery/network_info.py)"]
    ORCH --> DISC["DiscoveryProvider: HybridDiscoveryProvider"]
    DISC --> COL["SignalCollectors en paralelo (asyncio.gather)"]
    COL --> C1["OuiSignalCollector"]
    COL --> C2["MdnsSignalCollector"]
    COL --> C3["SsdpSignalCollector"]
    COL --> C4["NetbiosDnsCollector"]
    COL --> C5["PortBannerCollector"]
    C1 & C2 & C3 & C4 & C5 --> CLS["DeviceClassifier (engine/classifier.py)"]
    CLS --> REPO["TrustRepository: SqliteTrustRepository"]
    REPO --> OUT["Renderer Rich / Exporters / API JSON"]
    API --> WIFI["WifiInfoService (netsh/nmcli)"]
    API --> SPEED["SpeedTestService (Speedtest.net)"]
    API --> TRAFFIC["TrafficMonitor (psutil)"]
```

## Responsabilidad por capa

| Paquete | Responsabilidad | Archivo principal |
| :--- | :--- | :--- |
| `scanwifi.domain` | Modelos inmutables/tipados y contratos de extension | `src/scanwifi/domain/models.py`, `interfaces.py` |
| `scanwifi.discovery` | Deteccion de interfaz IPv4, gateway, tabla ARP y barrido de activacion | `src/scanwifi/discovery/active_sweep.py` |
| `scanwifi.collectors` | Recoleccion independiente de senales por protocolo | `src/scanwifi/collectors/*.py` |
| `scanwifi.engine` | Reglas declarativas, motor de puntuacion, ranking de nombres y pipeline | `src/scanwifi/engine/classifier.py`, `naming.py`, `pipeline.py` |
| `scanwifi.storage` | Persistencia de inventario autorizado, nombres personalizados, historial y speedtests | `src/scanwifi/storage/sqlite_repo.py` |
| `scanwifi.output` | Tablas de consola y exportadores de reportes | `src/scanwifi/output/renderer.py`, `exporters.py` |
| `scanwifi.web` | API FastAPI, trabajos en segundo plano, Wi-Fi, trafico, validacion por presencia y speedtest | `src/scanwifi/web/*.py` |
| `scanwifi.router` | Deteccion de router, TR-064, Hitron/CHITA3.1 e importacion de clientes | `src/scanwifi/router/*.py` |
| `scanwifi.cli` | Comandos de usuario y gestion de parametros | `src/scanwifi/cli/app.py` |
| `frontend` | Panel React/TypeScript con Vite | `frontend/src/` |

## Contratos de extensibilidad

### Agregar un nuevo colector de protocolo

Cualquier clase que implemente el protocolo `SignalCollector` puede inyectarse en `ScanOrchestrator`:

```python
class CustomSnmpCollector:
    name = "snmp"

    async def collect(
        self,
        hosts: list[HostCandidate],
        context: NetworkContext,
        config: ScanConfig,
    ) -> list[Signal]:
        ...
```

El colector solo debe emitir objetos `Signal(ip=..., source=..., key=..., value=...)`. El motor `DeviceClassifier` centraliza la fusion de todas las senales sin acoplamiento directo a sockets ni transporte.

### Limites de concurrencia y seguridad

- **Subred maxima por defecto:** `MAX_SWEEP_HOSTS = 1024` (`/22`) para evitar barridos accidentales sobre redes masivas.
- **Semaforos asincronos:** `wakeup_concurrency` (64) y `probe_concurrency` (48) evitan saturacion de descriptores de socket en Windows y routers domesticos.
- **Validacion XML y SSRF local en SSDP:** `SsdpSignalCollector` solo consulta URLs HTTP/HTTPS cuya IP coincida exactamente con el host local que respondio al `M-SEARCH` y rechaza documentos con `<!DOCTYPE` o `<!ENTITY`.

## API y trabajos en segundo plano

- `ScanJobManager` y `SpeedTestJobManager` serializan operaciones con `OperationGate`: no se ejecutan dos escaneos o speedtests simultaneos.
- Cada trabajo emite progreso por SSE (`/api/scan/{id}/events`, `/api/speedtest/{id}/events`).
- El frontend usa SSE con fallback de polling para tolerar proxys o navegadores que cortan la conexion.
- Los reportes completos se guardan como JSON en `scan_runs.report_json`. Las filas antiguas se reconstruyen desde `device_observations`.
- `SpeedTestService` usa la configuracion y los servidores publicos de Speedtest.net. El primer request de latencia se descarta para no contaminar ping/jitter.
- `WifiInfoService` consulta `netsh wlan` en Windows y `nmcli` en Linux, con cache TTL de 8 segundos.
- `TrafficMonitor` calcula la tasa instantanea de la interfaz con `psutil.net_io_counters`.
- `PresenceManager` ejecuta una sesion temporal de validacion fisica: sondea ICMP/TCP cada 2 segundos y registra apariciones/desapariciones. No usa el cache ARP para evitar falsos positivos.
- `RouterManager` detecta capacidades del gateway con caché positiva y negativa breve. `Tr064Provider` valida credenciales Basic/Digest contra el servicio Hosts y sondea sus endpoints en paralelo con timeout acotado; `HitronProvider` detecta CHITA/Hitron por la API local, confirma el login contra un endpoint autenticado, consulta `/1/Device/Hosts`, `/1/Device/WiFi/Client` y `/1/Device/WiFi/SSIDs` y reintenta una vez si la sesión caduca. `HuaweiProvider` detecta ONTs Huawei por `ProductName`/`CfgMode` y realiza el flujo clásico `GetRandCount.asp` + `login.cgi` (cookie y contraseña Base64) con un único intento por acción y re-login único tras caducidad. `GenericRouterProvider` detecta paneles web locales por título/fabricante y formulario de acceso, admite login por formulario HTML POST o HTTP Basic/Digest, mantiene cookies solo en memoria y rechaza formularios GET, acciones externas y redirecciones a otros hosts. Para bloqueo real usa `/1/Device/WiFi/AccessControl` (con CSRF y `_method=PUT`) y `/1/Device/Hosts/Pause`, verificando por relectura; `POST /api/router/unblock` revierte el bloqueo y `POST /api/router/logout` cierra la sesión y borra credenciales/cookies. La UI permite importar una tabla DHCP cuando el router no expone API.
- `web/wifi.py` lee la contraseña Wi-Fi actual bajo demanda (`netsh` en Windows o `nmcli` en Linux), con respaldo del router autenticado, y genera el QR localmente con `segno`; la respuesta usa `no-store` y no se persiste.
- `web/video_quality.py` reutiliza la selección de servidor de Speedtest y ejecuta descarga sostenida multiproceso, muestreo por segundo, latencia bajo carga y subida; `build_video_quality_result()` calcula la escalera de calidad, estabilidad, confianza, avisos Wi-Fi y recomendaciones. Los resultados se guardan en la tabla `video_tests` y se ejecutan mediante `VideoTestJobManager` bajo el mismo `OperationGate` que escaneo y Speedtest.
- `SqliteTrustRepository` agrupa MAC rotadas en `device_identities` (`known_devices.identity_id`), propaga alias/bloqueo entre ellas y guarda los conteos `unrecognized_count` compatibles con bases anteriores.
- `engine/name_diagnostics.py` construye el diagnostico por protocolo y fusiona nombres resueltos bajo demanda sin sobrescribir un alias manual.
- `SpeedTestService` prefiere el CLI oficial de Ookla si esta instalado y valida su version. El binario se descarga desde la fuente oficial solo con consentimiento de licencia; el fallback nativo queda etiquetado como tal.
