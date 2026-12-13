# Guia de Desarrollo y Pruebas

## Configuracion del entorno de desarrollo

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Verificacion de calidad

El proyecto utiliza `pytest` para pruebas unitarias e integracion offline, `ruff` para estilo/linting y `mypy --strict` para verificacion de tipos estaticos.

```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
```

## Estrategia de pruebas

Las pruebas automatizadas en `tests/` no dependen de hardware real ni acceso a la red LAN, permitiendo ejecucion deterministica en integracion continua:
- `tests/test_oui.py`: normalizacion MAC, deteccion de bit LAA y carga de cache OUI.
- `tests/test_parsers.py`: parseo seguro de XML UPnP/SSDP (incluyendo rechazo de `DOCTYPE`/`ENTITY`), respuestas binarias NBSTAT y salida `arp -a`.
- `tests/test_classifier.py`: perfiles completos simulados de iPhone con MAC aleatoria, Android TV Box, Smart TV LG, impresora HP, PC Windows y servidor Linux.
- `tests/test_pipeline_and_repo.py`: flujo completo de `ScanOrchestrator` con proveedores simulados, persistencia SQLite, ordenamientos y exportadores JSON/CSV/Markdown.

## Convenciones del proyecto

- Mantener tipado estricto compatible con `mypy --strict`.
- No introducir iconos ni caracteres decorativos en salidas CLI, reportes o documentacion.
- Conservar limites de seguridad en sondas de red (subred privada local y concurrencia acotada).
