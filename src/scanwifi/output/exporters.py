"""Report exporters for JSON, CSV, and Markdown formats."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from scanwifi.domain.models import ScanReport


class JsonExporter:
    """Exports full ScanReport metadata and device profiles as formatted JSON."""

    format_name = "json"

    def export(self, report: ScanReport, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = report.model_dump(mode="json")
        output_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return output_path


class CsvExporter:
    """Exports flat device table suitable for spreadsheets and SIEM ingestion."""

    format_name = "csv"

    def export(self, report: ScanReport, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = [
            "trust_status",
            "ip",
            "mac",
            "mac_randomized",
            "alias",
            "hostname",
            "os_family",
            "category",
            "brand",
            "model",
            "confidence",
            "confidence_score",
            "open_ports",
            "trust_note",
        ]
        with output_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for dev in report.devices:
                writer.writerow(
                    {
                        "trust_status": dev.trust_status.value,
                        "ip": dev.ip,
                        "mac": dev.mac or "",
                        "mac_randomized": dev.mac_randomized,
                        "alias": dev.alias or "",
                        "hostname": dev.hostname or "",
                        "os_family": dev.os_family.value,
                        "category": dev.category.value,
                        "brand": dev.brand or "",
                        "model": dev.model or "",
                        "confidence": dev.confidence.value,
                        "confidence_score": dev.confidence_score,
                        "open_ports": ",".join(str(p) for p in dev.open_ports),
                        "trust_note": dev.trust_note or "",
                    }
                )
        return output_path


class MarkdownExporter:
    """Exports a clean Markdown audit report without icons."""

    format_name = "md"

    def export(self, report: ScanReport, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            f"# Reporte de Auditoria de Red ({report.scan_id})",
            "",
            f"- **Subred:** `{report.network.subnet_cidr}`",
            f"- **Interfaz:** `{report.network.interface_name}`",
            f"- **Gateway:** `{report.network.gateway_ip or 'N/D'}`",
            f"- **Duracion:** `{report.duration_seconds:.2f}s`",
            f"- **Total:** {report.total_devices} | **Autorizados:** {report.authorized_count} | "
            f"**No reconocidos:** {report.unrecognized_count} | "
            f"**Sospechosos:** {report.suspicious_count} | **Intrusos:** {report.intruder_count}",
            "",
            (
                "| Estado | IP | MAC | Nombre / Alias | "
                "Sistema Operativo | Tipo | Marca | Modelo | Confianza |"
            ),
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for dev in report.devices:
            name = dev.alias or dev.hostname or "-"
            lines.append(
                f"| {dev.trust_status.value} | {dev.ip} | {dev.mac or 'N/D'} | {name} | "
                f"{dev.os_family.value} | {dev.category.value} | {dev.brand or '-'} | "
                f"{dev.model or '-'} | {dev.confidence.value} ({dev.confidence_score}) |"
            )
        output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return output_path


def get_exporter(format_or_path: Path) -> JsonExporter | CsvExporter | MarkdownExporter:
    """Select exporter based on file extension."""
    suffix = format_or_path.suffix.lower()
    if suffix == ".csv":
        return CsvExporter()
    if suffix in (".md", ".markdown"):
        return MarkdownExporter()
    return JsonExporter()
