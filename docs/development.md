# Guia de Desarrollo y Pruebas

## Configuracion del entorno de desarrollo

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Verificacion de calidad

El proyecto utiliza `pytest` para pruebas unitarias e integracion offline, `ruff` para estilo/linting, `mypy --strict` para verificacion de tipos estaticos y TypeScript estricto para el frontend.

```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
npm --prefix frontend run typecheck
npm --prefix frontend run build
```

## Panel web

```powershell
npm --prefix frontend install
npm --prefix frontend run dev
```

Vite sirve el panel en `http://127.0.0.1:5173` con proxy hacia FastAPI en `http://127.0.0.1:8765`. Para levantar solo el backend:

```powershell
.\.venv\Scripts\python.exe -m scanwifi ui --no-browser
```

La compilacion de produccion escribe en `src/scanwifi/web/static/`, que FastAPI monta como aplicacion estatica.

## Estrategia de pruebas

Las pruebas automatizadas en `tests/` no dependen de hardware real ni acceso a la red LAN, permitiendo ejecucion deterministica en integracion continua:
- `tests/test_oui.py`: normalizacion MAC, deteccion de bit LAA y carga de cache OUI.
- `tests/test_parsers.py`: parseo seguro de XML UPnP/SSDP (incluyendo rechazo de `DOCTYPE`/`ENTITY`), respuestas binarias NBSTAT y salida `arp -a`.
- `tests/test_classifier.py`: perfiles completos simulados de iPhone con MAC aleatoria, Android TV Box, Smart TV LG, impresora HP, PC Windows y servidor Linux.
- `tests/test_pipeline_and_repo.py`: flujo completo de `ScanOrchestrator` con proveedores simulados, persistencia SQLite, ordenamientos y exportadores JSON/CSV/Markdown.
- `tests/test_wifi_and_speedtest.py`: parseo `netsh` en espanol/ingles, bandas, senal, RSSI, BSSID y helpers de Speedtest.
- `tests/test_naming.py`: normalizacion de nombres, filtro de etiquetas genericas, ranking de fuentes y alias manual.
- `tests/test_router_and_cli.py`: parser TR-064, clientes Hitron, XML de Nmap y conversion del JSON oficial de Ookla.
- `tests/test_web_api.py`: API FastAPI con base temporal, reconciliacion de confianza, estado `NO RECONOCIDO`, vinculacion de identidades multi-MAC, resolucion de nombres, linea base, nombres personalizados, clientes de router, presencia, historial de velocidad, exportacion y migracion de esquema legado.
- `tests/test_name_diagnostics.py`: diagnostico por protocolo, respuestas genericas descartadas y conservacion de alias manuales.
- `tests/test_router_and_cli.py`: parser Hitron `Hosts_List`/`Client_List`, login compatible con la API local, lectura combinada de clientes, bloqueo/desbloqueo por Access Control y Pause/Resume con CSRF y verificacion por relectura.
- `tests/test_router_generic_and_sessions.py`: deteccion de paneles web genericos, formularios HTML con CSRF, HTTP Basic/Digest, rechazo de formularios GET y acciones externas, re-login tras caducidad de sesion en Hitron y panel generico, validacion real de credenciales TR-064 y cierre de sesion via API.
- `tests/test_router_huawei.py`: deteccion de Huawei ONT HG8145X6-10, login clasico `GetRandCount.asp` + `login.cgi` con token/cookie/Base64, rechazo de contrasena incorrecta sin reintentos, re-login unico tras caducidad, modo PBKDF2 no soportado y rechazo de redirecciones externas.
- `tests/test_pwa.py`: manifiesto, cabeceras del service worker, revision de cache del shell, precarga sin cache HTTP y registro con `updateViaCache: none`.
- `tests/test_wifi_and_speedtest.py`: parseo de `netsh wlan show profile ... key=clear` en espanol/ingles, lectura local de credenciales y generacion/escape de payload QR Wi-Fi.
- `tests/test_video_quality.py`: metricas de throughput, escalera de calidad, estabilidad, videollamada, avisos Wi-Fi, persistencia SQLite y API de trabajos de video.

## Convenciones del proyecto

- Mantener tipado estricto compatible con `mypy --strict` y TypeScript estricto.
- No introducir iconos ni caracteres decorativos en salidas CLI, reportes o documentacion.
- Conservar limites de seguridad en sondas de red (subred privada local y concurrencia acotada).
- El panel web escucha en `127.0.0.1` por defecto y no implementa autenticacion remota.
- El test de velocidad consume datos y debe ejecutarse solo por accion explicita del usuario.
