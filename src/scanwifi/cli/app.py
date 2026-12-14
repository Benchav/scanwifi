"""Typer CLI application providing simple commands for network scanning and auditing."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import webbrowser
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import httpx
import typer
from rich.console import Console

from scanwifi import __version__
from scanwifi.config import ScanConfig
from scanwifi.discovery.arp_table import normalize_mac
from scanwifi.domain.models import (
    DeviceCategory,
    OSFamily,
    SortField,
    TrustRecord,
    TrustStatus,
)
from scanwifi.engine import ScanOrchestrator
from scanwifi.output import (
    get_exporter,
    render_device_inspection,
    render_inventory,
    render_scan_report,
)
from scanwifi.storage import SqliteTrustRepository

app = typer.Typer(
    name="scanwifi",
    help="Auditoria de red local, fingerprinting de dispositivos y deteccion de intrusos.",
    no_args_is_help=True,
)
console = Console()

DbPathOpt = Annotated[
    Path,
    typer.Option("--db", help="Ruta a la base de datos SQLite."),
]


def _build_orchestrator(config: ScanConfig) -> tuple[SqliteTrustRepository, ScanOrchestrator]:
    repo = SqliteTrustRepository(config.db_path)
    repo.initialize()
    return repo, ScanOrchestrator(repository=repo)


@app.command()
def version() -> None:
    """Muestra la version instalada de scanwifi."""
    console.print(f"scanwifi {__version__}")


@app.command()
def scan(
    subnet: Annotated[
        str | None,
        typer.Option("--subnet", "-s", help="Subred CIDR, ej. 192.168.1.0/24."),
    ] = None,
    interface: Annotated[
        str | None,
        typer.Option("--interface", "-i", help="Nombre de interfaz de red."),
    ] = None,
    sort: Annotated[
        SortField,
        typer.Option("--sort", help="Orden de la lista: status, os, type, ip, name."),
    ] = SortField.STATUS,
    fast: Annotated[
        bool,
        typer.Option("--fast", "-f", help="Escaneo rapido con ventanas reducidas."),
    ] = False,
    intruders_only: Annotated[
        bool,
        typer.Option("--intruders", help="Mostrar unicamente intrusos o sospechosos."),
    ] = False,
    no_ports: Annotated[
        bool,
        typer.Option("--no-ports", help="Omitir sondeo de puertos TCP."),
    ] = False,
    export_path: Annotated[
        Path | None,
        typer.Option("--export", "-e", help="Exportar resultados a .json, .csv o .md."),
    ] = None,
    db_path: DbPathOpt = Path("data/scanwifi.db"),
) -> None:
    """Escanea la red local, clasifica dispositivos y detecta posibles intrusos."""
    config = ScanConfig(
        subnet=subnet,
        interface=interface,
        fast_mode=fast,
        enable_port_probe=not no_ports,
        db_path=db_path,
    )
    _, orchestrator = _build_orchestrator(config)

    with console.status("Escaneando red local y recolectando huellas de dispositivos..."):
        report = asyncio.run(orchestrator.run_scan(config, sort_by=sort))

    render_scan_report(console, report, only_intruders=intruders_only)

    if export_path is not None:
        exporter = get_exporter(export_path)
        written = exporter.export(report, export_path)
        console.print(f"[green]Reporte exportado en:[/green] {written}")


@app.command()
def inspect(
    target: Annotated[
        str,
        typer.Argument(help="Direccion IP o MAC del ultimo escaneo a inspeccionar."),
    ],
    db_path: DbPathOpt = Path("data/scanwifi.db"),
) -> None:
    """Muestra la evidencia tecnica y puntuacion de un dispositivo detectado."""
    repo = SqliteTrustRepository(db_path)
    repo.initialize()
    profile = repo.get_last_device(target)
    if profile is None:
        console.print(
            f"[red]No se encontro '{target}' en el historial. "
            "Ejecuta primero `scanwifi scan`.[/red]"
        )
        raise typer.Exit(code=1)
    render_device_inspection(console, profile)


@app.command()
def trust(
    target: Annotated[
        str,
        typer.Argument(help="IP o direccion MAC del dispositivo a autorizar."),
    ],
    alias: Annotated[
        str | None,
        typer.Option("--alias", "-a", help="Nombre legible del dispositivo."),
    ] = None,
    owner: Annotated[
        str | None,
        typer.Option("--owner", "-o", help="Propietario del dispositivo."),
    ] = None,
    category: Annotated[
        DeviceCategory | None,
        typer.Option("--type", help="Tipo esperado."),
    ] = None,
    os_family: Annotated[
        OSFamily | None,
        typer.Option("--os", help="Sistema operativo esperado."),
    ] = None,
    block: Annotated[
        bool,
        typer.Option("--block", help="Registrar como bloqueado/no autorizado."),
    ] = False,
    db_path: DbPathOpt = Path("data/scanwifi.db"),
) -> None:
    """Autoriza (o bloquea con --block) un dispositivo real en el inventario local."""
    repo = SqliteTrustRepository(db_path)
    repo.initialize()

    observed = repo.get_last_device(target)
    mac = normalize_mac(target) or (observed.mac if observed else None)
    if not mac:
        console.print(
            "[red]No se pudo resolver una MAC valida para el objetivo. "
            "Ejecuta `scanwifi scan` primero o indica la MAC directamente.[/red]"
        )
        raise typer.Exit(code=1)

    resolved_alias = alias or (observed.hostname if observed and observed.hostname else None)
    if not resolved_alias:
        if observed and observed.brand:
            resolved_alias = f"{observed.brand} ({mac[-5:]})"
        else:
            resolved_alias = f"Dispositivo-{mac[-5:]}"

    record = TrustRecord(
        mac=mac,
        alias=resolved_alias,
        owner=owner,
        expected_category=category or (observed.category if observed else None),
        expected_os=os_family or (observed.os_family if observed else None),
        trusted=not block,
        fingerprint_id=observed.fingerprint_id if observed else None,
        last_ip=observed.ip if observed else None,
        last_seen=datetime.now(UTC),
    )
    repo.upsert(record)
    action_label = "BLOQUEADO" if block else "AUTORIZADO"
    console.print(f"[green]Dispositivo {action_label}:[/green] {record.alias} ({record.mac})")


@app.command()
def untrust(
    target: Annotated[
        str,
        typer.Argument(help="IP o MAC del dispositivo a remover del inventario."),
    ],
    db_path: DbPathOpt = Path("data/scanwifi.db"),
) -> None:
    """Elimina un dispositivo del inventario de confianza."""
    repo = SqliteTrustRepository(db_path)
    repo.initialize()
    observed = repo.get_last_device(target)
    mac = normalize_mac(target) or (observed.mac if observed else None)
    if not mac:
        console.print("[red]MAC invalida o no encontrada en historial.[/red]")
        raise typer.Exit(code=1)

    removed = repo.remove(mac)
    if removed:
        console.print(f"[yellow]Dispositivo eliminado del inventario:[/yellow] {mac}")
    else:
        console.print(f"[red]La MAC {mac} no estaba registrada en el inventario.[/red]")
        raise typer.Exit(code=1)


@app.command()
def name(
    target: Annotated[
        str,
        typer.Argument(help="IP o MAC del dispositivo a nombrar."),
    ],
    alias: Annotated[
        str,
        typer.Argument(help="Nombre exacto visible para el dispositivo."),
    ],
    db_path: DbPathOpt = Path("data/scanwifi.db"),
) -> None:
    """Asigna un nombre exacto persistente a un dispositivo detectado."""
    repo = SqliteTrustRepository(db_path)
    repo.initialize()
    observed = repo.get_last_device(target)
    mac = normalize_mac(target) or (observed.mac if observed else None)
    if not mac:
        console.print(
            "[red]No se pudo resolver una MAC. Ejecuta `scanwifi scan` primero "
            "o indica la MAC directamente.[/red]"
        )
        raise typer.Exit(code=1)
    try:
        saved = repo.set_device_alias(mac, alias)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Nombre guardado:[/green] {saved} ({mac})")


@app.command()
def baseline(
    subnet: Annotated[
        str | None,
        typer.Option("--subnet", "-s", help="Subred CIDR."),
    ] = None,
    approve_all: Annotated[
        bool,
        typer.Option("--all", help="Autorizar todos los dispositivos actuales sin confirmar."),
    ] = False,
    db_path: DbPathOpt = Path("data/scanwifi.db"),
) -> None:
    """Escanea la red y crea la linea base de dispositivos reales autorizados."""
    config = ScanConfig(subnet=subnet, db_path=db_path)
    repo, orchestrator = _build_orchestrator(config)

    with console.status("Ejecutando escaneo inicial para construir inventario base..."):
        report = asyncio.run(orchestrator.run_scan(config, sort_by=SortField.IP))

    render_scan_report(console, report)
    enrolled = 0

    for dev in report.devices:
        if not dev.mac:
            continue
        existing = repo.get_by_mac(dev.mac)
        if existing is not None:
            continue

        default_alias = dev.hostname or (
            f"{dev.brand} {dev.category.value}" if dev.brand else f"{dev.category.value} ({dev.ip})"
        )
        if not approve_all:
            prompt = (
                f"Autorizar {dev.ip} ({dev.mac}) "
                f"[{dev.os_family.value} / {dev.category.value}] como '{default_alias}'?"
            )
            if not typer.confirm(prompt, default=True):
                continue

        repo.upsert(
            TrustRecord(
                mac=dev.mac,
                alias=default_alias,
                expected_category=dev.category,
                expected_os=dev.os_family,
                trusted=True,
                fingerprint_id=dev.fingerprint_id,
                last_ip=dev.ip,
            )
        )
        enrolled += 1

    console.print(
        f"[green]Linea base actualizada.[/green] Nuevos dispositivos autorizados: {enrolled}"
    )


@app.command(name="list")
def list_devices(
    db_path: DbPathOpt = Path("data/scanwifi.db"),
) -> None:
    """Lista todos los dispositivos registrados en el inventario de confianza."""
    repo = SqliteTrustRepository(db_path)
    repo.initialize()
    render_inventory(console, repo.list_all())


@app.command()
def watch(
    interval: Annotated[
        int,
        typer.Option("--interval", "-n", min=10, help="Segundos entre escaneos."),
    ] = 60,
    subnet: Annotated[
        str | None,
        typer.Option("--subnet", "-s", help="Subred CIDR."),
    ] = None,
    fast: Annotated[
        bool,
        typer.Option("--fast/--full", help="Usar modo rapido en monitoreo."),
    ] = True,
    db_path: DbPathOpt = Path("data/scanwifi.db"),
) -> None:
    """Monitorea continuamente la red y alerta al instante si aparece un intruso."""
    config = ScanConfig(subnet=subnet, fast_mode=fast, db_path=db_path)
    _, orchestrator = _build_orchestrator(config)
    seen_alert_macs: set[str] = set()

    console.print(
        f"[bold]Iniciando monitoreo continuo cada {interval}s.[/bold] Presiona Ctrl+C para detener."
    )
    try:
        while True:
            report = asyncio.run(orchestrator.run_scan(config, sort_by=SortField.STATUS))
            intruders = [
                d
                for d in report.devices
                if d.trust_status in (TrustStatus.INTRUDER, TrustStatus.SUSPICIOUS)
            ]
            timestamp = datetime.now().strftime("%H:%M:%S")
            if intruders:
                console.print(
                    f"[bold red][{timestamp}] ALERTA: {len(intruders)} "
                    "dispositivo(s) no verificado(s) detectado(s).[/bold red]"
                )
                for intr in intruders:
                    key = intr.mac or intr.ip
                    is_new = key not in seen_alert_macs
                    seen_alert_macs.add(key)
                    tag = "NUEVO" if is_new else "ACTIVO"
                    console.print(
                        f"  - [{tag}] {intr.ip} | MAC={intr.mac or 'N/D'} | "
                        f"OS={intr.os_family.value} | Tipo={intr.category.value} | "
                        f"Marca={intr.brand or 'N/D'}"
                    )
            else:
                console.print(
                    f"[green][{timestamp}] Sin alertas criticas "
                    f"({report.authorized_count} autorizados, "
                    f"{report.unrecognized_count} no reconocidos, "
                    f"{report.total_devices} en total).[/green]"
                )
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\nMonitoreo detenido por el usuario.")


@app.command(name="oui-update")
def oui_update(
    output: Annotated[
        Path,
        typer.Option("--output", help="Ruta del archivo JSON de cache OUI."),
    ] = Path("data/oui_cache.json"),
) -> None:
    """Descarga el catalogo extendido IEEE/Wireshark OUI para deteccion offline."""
    url = "https://www.wireshark.org/download/automated/data/manuf"
    console.print(f"Descargando catalogo OUI desde {url} ...")
    try:
        resp = httpx.get(url, timeout=20.0, follow_redirects=True)
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        console.print(f"[red]Error descargando catalogo OUI:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    parsed: dict[str, str] = {}
    for line in resp.text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split("\t")
        if len(parts) < 2:
            continue
        prefix_raw = parts[0].strip()
        if "/" in prefix_raw:
            continue
        hex_only = prefix_raw.replace(":", "").replace("-", "").upper()
        if len(hex_only) == 6:
            vendor = (parts[2] if len(parts) >= 3 and parts[2].strip() else parts[1]).strip()
            parsed[hex_only] = vendor

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(parsed, ensure_ascii=False), encoding="utf-8")
    console.print(
        f"[green]Catalogo OUI actualizado:[/green] {len(parsed)} prefijos guardados en {output}"
    )


@app.command()
def ui(
    host: Annotated[
        str,
        typer.Option("--host", help="Interfaz de escucha del panel local."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", "-p", min=1024, max=65535, help="Puerto del panel local."),
    ] = 8765,
    no_browser: Annotated[
        bool,
        typer.Option("--no-browser", help="No abrir el navegador automaticamente."),
    ] = False,
    db_path: DbPathOpt = Path("data/scanwifi.db"),
) -> None:
    """Abre el panel profesional Scan WiFi JoshBen en el navegador."""
    try:
        import uvicorn
    except ImportError as exc:
        console.print(
            "[red]Faltan dependencias web.[/red] Instala con "
            "`.\\\\.venv\\\\Scripts\\\\python.exe -m pip install -e .`"
        )
        raise typer.Exit(code=1) from exc

    from scanwifi.web.app import create_app

    application = create_app(db_path=db_path)
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}"
    console.print(f"[bold]Scan WiFi JoshBen[/bold] disponible en [cyan]{url}[/cyan]")
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(
            "[yellow]Aviso:[/yellow] el panel no tiene autenticacion. "
            "Usa 127.0.0.1 salvo que controles el acceso a tu red."
        )
    if not no_browser:
        threading.Timer(1.4, lambda: webbrowser.open(url)).start()
    uvicorn.run(application, host=host, port=port, log_level="info")


def main() -> None:
    """CLI entrypoint registered in pyproject.toml."""
    app()
