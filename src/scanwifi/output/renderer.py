"""Rich console rendering for network reports, inspection details, and device inventory."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceProfile,
    ScanReport,
    TrustRecord,
    TrustStatus,
)

STATUS_STYLE = {
    TrustStatus.INTRUDER: "bold red",
    TrustStatus.SUSPICIOUS: "bold yellow",
    TrustStatus.UNRECOGNIZED: "magenta",
    TrustStatus.UNVERIFIED: "yellow",
    TrustStatus.AUTHORIZED: "green",
    TrustStatus.GATEWAY: "cyan",
}

CONFIDENCE_STYLE = {
    ConfidenceLevel.HIGH: "green",
    ConfidenceLevel.MEDIUM: "yellow",
    ConfidenceLevel.LOW: "dim",
}


def render_scan_report(
    console: Console,
    report: ScanReport,
    only_intruders: bool = False,
) -> None:
    """Render summary header, OS/category breakdown, and ordered device table."""
    unverified_count = sum(1 for d in report.devices if d.trust_status == TrustStatus.UNVERIFIED)
    os_counts = Counter(d.os_family.value for d in report.devices)
    cat_counts = Counter(d.category.value for d in report.devices)
    os_summary = ", ".join(f"{k}: {v}" for k, v in os_counts.most_common())
    cat_summary = ", ".join(f"{k}: {v}" for k, v in cat_counts.most_common())

    summary_text = (
        f"Interfaz: [bold]{report.network.interface_name}[/bold] | "
        f"Subred: [bold]{report.network.subnet_cidr}[/bold] | "
        f"Gateway: [bold]{report.network.gateway_ip or 'N/A'}[/bold] | "
        f"Duracion: [bold]{report.duration_seconds:.2f}s[/bold]\n"
        f"Total: [bold]{report.total_devices}[/bold] | "
        f"Autorizados: [green]{report.authorized_count}[/green] | "
        f"Sin validar: [yellow]{unverified_count}[/yellow] | "
        f"No reconocidos: [magenta]{report.unrecognized_count}[/magenta] | "
        f"Sospechosos: [yellow]{report.suspicious_count}[/yellow] | "
        f"Intrusos: [bold red]{report.intruder_count}[/bold red]\n"
        f"[dim]SO:[/dim] {os_summary}\n"
        f"[dim]Tipos:[/dim] {cat_summary}"
    )
    console.print(
        Panel(summary_text, title=f"Auditoria de Red - ID {report.scan_id}", expand=False)
    )

    devices = report.devices
    if only_intruders:
        devices = [
            d for d in devices if d.trust_status in (TrustStatus.INTRUDER, TrustStatus.SUSPICIOUS)
        ]

    if not devices:
        console.print("[green]No se detectaron dispositivos para los filtros aplicados.[/green]")
        return

    table = Table(show_header=True, header_style="bold", padding=(0, 1), expand=False)
    table.add_column("#", justify="right", style="dim", no_wrap=True)
    table.add_column("Estado", no_wrap=True)
    table.add_column("IP", no_wrap=True)
    table.add_column("MAC", no_wrap=True)
    table.add_column("Nombre", min_width=12, no_wrap=True)
    table.add_column("SO", no_wrap=True)
    table.add_column("Tipo", no_wrap=True)
    table.add_column("Marca / Modelo", min_width=12)
    table.add_column("Conf.", no_wrap=True)

    has_unresolved_non_laa_brand = False

    for idx, dev in enumerate(devices, start=1):
        status_style = STATUS_STYLE.get(dev.trust_status, "white")
        conf_style = CONFIDENCE_STYLE.get(dev.confidence, "white")

        mac_display = dev.mac or "N/D"
        if dev.mac and dev.mac_randomized:
            mac_display = f"{dev.mac}*"

        name_parts = []
        primary_name = dev.alias or dev.display_name
        if primary_name:
            name_parts.append(f"[bold]{primary_name}[/bold]")
        if dev.hostname and dev.hostname != primary_name:
            name_parts.append(dev.hostname)
        if dev.display_name and dev.display_name not in (primary_name, dev.hostname):
            name_parts.append(dev.display_name)
        name_display = " / ".join(name_parts) if name_parts else "-"

        brand_model_parts = [p for p in (dev.brand, dev.model) if p]
        brand_model_display = " / ".join(brand_model_parts) if brand_model_parts else "-"
        if not dev.brand and dev.mac and not dev.mac_randomized:
            has_unresolved_non_laa_brand = True

        table.add_row(
            str(idx),
            f"[{status_style}]{dev.trust_status.value}[/{status_style}]",
            dev.ip,
            mac_display,
            name_display,
            dev.os_family.value,
            dev.category.value,
            brand_model_display,
            f"[{conf_style}]{dev.confidence.value} ({dev.confidence_score})[/{conf_style}]",
        )

    console.print(table)
    if any(d.mac_randomized for d in devices):
        console.print("[dim]* MAC aleatoria/privada (bit LAA activo).[/dim]")
    if unverified_count > 0:
        console.print(
            "[yellow]Criterio:[/yellow] Aun no hay inventario base. "
            "Ejecuta `.\\scanwifi.ps1 baseline` para aprobar tus dispositivos reales; "
            "luego todo equipo nuevo se marcara como NO RECONOCIDO."
        )
    else:
        console.print(
            "[dim]Criterio: AUTORIZADO = MAC validada | NO RECONOCIDO = MAC nueva o aleatoria "
            "sin identidad autorizada | SOSPECHOSO = cambio de perfil o huella L7 conocida | "
            "INTRUSO = bloqueado explicitamente.[/dim]"
        )
    if has_unresolved_non_laa_brand and not Path("data/oui_cache.json").exists():
        console.print(
            "[dim]Sugerencia: ejecuta `.\\scanwifi.ps1 oui-update` "
            "para ampliar la base offline de fabricantes (OUI).[/dim]"
        )


def render_device_inspection(console: Console, dev: DeviceProfile) -> None:
    """Render full technical evidence and scoring breakdown for a single host."""
    header = (
        f"IP: [bold]{dev.ip}[/bold] | MAC: [bold]{dev.mac or 'N/D'}[/bold] "
        f"{'(MAC Aleatoria/LAA)' if dev.mac_randomized else ''}\n"
        f"Estado: [{STATUS_STYLE.get(dev.trust_status, 'white')}]{dev.trust_status.value}[/] "
        f"- {dev.trust_note or ''}\n"
        f"OS: [bold]{dev.os_family.value}[/bold] | Tipo: [bold]{dev.category.value}[/bold] | "
        f"Marca: [bold]{dev.brand or 'N/D'}[/bold] | Modelo: [bold]{dev.model or 'N/D'}[/bold]\n"
        f"Nombre detectado: [bold]{dev.display_name or 'No expuesto'}[/bold] "
        f"({dev.name_source or 'sin fuente'}) | Hostname: {dev.hostname or 'N/D'}\n"
        f"Alias: {dev.alias or 'N/D'} | Huella L7: {dev.fingerprint_id or 'N/D'}\n"
        f"Puertos abiertos: {', '.join(str(p) for p in dev.open_ports) or 'Ninguno detectado'}"
    )
    console.print(Panel(header, title=f"Inspeccion de Dispositivo {dev.ip}", expand=False))

    ev_table = Table(title="Evidencia de Clasificacion", show_header=True, expand=False)
    ev_table.add_column("Fuente", no_wrap=True)
    ev_table.add_column("Peso", justify="right", width=6)
    ev_table.add_column("Detalle")
    for item in dev.evidence:
        ev_table.add_row(item.source, str(item.weight), item.detail)
    console.print(ev_table)


def render_inventory(console: Console, records: list[TrustRecord]) -> None:
    """Render the persisted baseline of known/trusted devices."""
    if not records:
        console.print(
            "[yellow]El inventario esta vacio. "
            "Usa `scanwifi baseline` o `scanwifi trust` para registrar dispositivos.[/yellow]"
        )
        return

    table = Table(title="Inventario de Dispositivos Registrados", show_header=True, expand=False)
    table.add_column("Alias")
    table.add_column("MAC", no_wrap=True)
    table.add_column("Estado", no_wrap=True)
    table.add_column("Propietario")
    table.add_column("OS Esperado", no_wrap=True)
    table.add_column("Tipo Esperado", no_wrap=True)
    table.add_column("Ultima IP", no_wrap=True)

    for rec in records:
        estado = "[green]AUTORIZADO[/green]" if rec.trusted else "[red]BLOQUEADO[/red]"
        table.add_row(
            rec.alias,
            rec.mac,
            estado,
            rec.owner or "-",
            rec.expected_os.value if rec.expected_os else "-",
            rec.expected_category.value if rec.expected_category else "-",
            rec.last_ip or "-",
        )
    console.print(table)
