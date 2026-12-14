"""SQLite repository for trusted device baselines, scan history, and speed tests."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from scanwifi.discovery.arp_table import normalize_mac
from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceCategory,
    DeviceProfile,
    NetworkContext,
    OSFamily,
    ScanReport,
    ScanRunSummary,
    SpeedTestResult,
    TrustRecord,
)
from scanwifi.engine.naming import is_probable_generated_label, sanitize_profile_names


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


class SqliteTrustRepository:
    """Persists known authorized devices, scan runs, observations, and speed tests."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=8000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    @staticmethod
    def _ensure_column(
        conn: sqlite3.Connection,
        table: str,
        column: str,
        definition: str,
    ) -> None:
        columns = {str(row["name"]) for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def initialize(self) -> None:
        """Create or migrate the database schema."""
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS known_devices (
                    mac TEXT PRIMARY KEY,
                    alias TEXT NOT NULL,
                    owner TEXT,
                    expected_category TEXT,
                    expected_os TEXT,
                    trusted INTEGER NOT NULL DEFAULT 1,
                    fingerprint_id TEXT,
                    last_ip TEXT,
                    notes TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_known_fingerprint
                    ON known_devices(fingerprint_id);

                CREATE TABLE IF NOT EXISTS scan_runs (
                    scan_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    duration_seconds REAL NOT NULL,
                    subnet_cidr TEXT NOT NULL,
                    total_devices INTEGER NOT NULL,
                    intruder_count INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS device_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    mac TEXT,
                    observed_at TEXT NOT NULL,
                    profile_json TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scan_runs(scan_id)
                );

                CREATE INDEX IF NOT EXISTS idx_obs_ip ON device_observations(ip);
                CREATE INDEX IF NOT EXISTS idx_obs_mac ON device_observations(mac);

                CREATE TABLE IF NOT EXISTS speed_tests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tested_at TEXT NOT NULL,
                    download_mbps REAL NOT NULL,
                    upload_mbps REAL NOT NULL,
                    ping_ms REAL NOT NULL,
                    jitter_ms REAL NOT NULL,
                    isp TEXT,
                    server_name TEXT,
                    server_id TEXT,
                    public_ip TEXT,
                    source TEXT NOT NULL,
                    duration_seconds REAL NOT NULL,
                    engine TEXT NOT NULL DEFAULT 'native',
                    tool_version TEXT,
                    packet_loss_percent REAL,
                    loaded_latency_ms REAL,
                    data_used_mb REAL,
                    result_url TEXT
                );

                CREATE TABLE IF NOT EXISTS device_names (
                    mac TEXT PRIMARY KEY,
                    alias TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'manual',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            self._ensure_column(conn, "scan_runs", "authorized_count", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "scan_runs", "suspicious_count", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "scan_runs", "network_json", "TEXT")
            self._ensure_column(conn, "scan_runs", "report_json", "TEXT")
            self._ensure_column(conn, "speed_tests", "engine", "TEXT NOT NULL DEFAULT 'native'")
            self._ensure_column(conn, "speed_tests", "tool_version", "TEXT")
            self._ensure_column(conn, "speed_tests", "packet_loss_percent", "REAL")
            self._ensure_column(conn, "speed_tests", "loaded_latency_ms", "REAL")
            self._ensure_column(conn, "speed_tests", "data_used_mb", "REAL")
            self._ensure_column(conn, "speed_tests", "result_url", "TEXT")

    def clean_legacy_generated_names(self) -> int:
        """Remove invented labels from old baselines, observations, and reports.

        The operation is idempotent and preserves names explicitly stored in
        `device_names` as user-provided aliases.
        """
        cleaned = 0
        with self._connect() as conn:
            manual_rows = conn.execute("SELECT mac, alias FROM device_names").fetchall()
            manual = {str(row["mac"]): str(row["alias"]) for row in manual_rows if row["alias"]}
            known_rows = conn.execute("SELECT mac, alias FROM known_devices").fetchall()
            for row in known_rows:
                mac = normalize_mac(str(row["mac"]))
                if not mac:
                    continue
                current = str(row["alias"] or "")
                target = manual.get(mac) or (
                    "" if is_probable_generated_label(current) else current
                )
                if target != current:
                    conn.execute(
                        "UPDATE known_devices SET alias = ? WHERE mac = ?",
                        (target, mac),
                    )
                    cleaned += 1

            observation_rows = conn.execute(
                "SELECT id, profile_json FROM device_observations"
            ).fetchall()
            for row in observation_rows:
                try:
                    profile = DeviceProfile.model_validate_json(str(row["profile_json"]))
                except ValueError:
                    continue
                changed = False
                manual_alias = manual.get(normalize_mac(profile.mac) or "")
                if manual_alias:
                    if profile.alias != manual_alias or profile.display_name != manual_alias:
                        profile.alias = manual_alias
                        profile.display_name = manual_alias
                        profile.name_source = "manual"
                        profile.name_confidence = ConfidenceLevel.HIGH
                        changed = True
                else:
                    before = (
                        profile.alias,
                        profile.display_name,
                        profile.name_source,
                        profile.name_confidence,
                    )
                    sanitize_profile_names(profile)
                    after = (
                        profile.alias,
                        profile.display_name,
                        profile.name_source,
                        profile.name_confidence,
                    )
                    changed = before != after
                if changed:
                    conn.execute(
                        "UPDATE device_observations SET profile_json = ? WHERE id = ?",
                        (profile.model_dump_json(), row["id"]),
                    )
                    cleaned += 1

            report_rows = conn.execute(
                "SELECT scan_id, report_json FROM scan_runs WHERE report_json IS NOT NULL"
            ).fetchall()
            for row in report_rows:
                try:
                    report = ScanReport.model_validate_json(str(row["report_json"]))
                except ValueError:
                    continue
                changed = False
                for device in report.devices:
                    manual_alias = manual.get(normalize_mac(device.mac) or "")
                    if manual_alias:
                        if device.alias != manual_alias or device.display_name != manual_alias:
                            device.alias = manual_alias
                            device.display_name = manual_alias
                            device.name_source = "manual"
                            device.name_confidence = ConfidenceLevel.HIGH
                            changed = True
                    else:
                        before = (
                            device.alias,
                            device.display_name,
                            device.name_source,
                            device.name_confidence,
                        )
                        sanitize_profile_names(device)
                        after = (
                            device.alias,
                            device.display_name,
                            device.name_source,
                            device.name_confidence,
                        )
                        if before != after:
                            changed = True
                if changed:
                    conn.execute(
                        "UPDATE scan_runs SET report_json = ? WHERE scan_id = ?",
                        (report.model_dump_json(), row["scan_id"]),
                    )
                    cleaned += 1
        return cleaned

    def _row_to_trust_record(self, row: sqlite3.Row) -> TrustRecord:
        cat_raw = row["expected_category"]
        os_raw = row["expected_os"]
        return TrustRecord(
            mac=str(row["mac"]),
            alias=str(row["alias"]),
            owner=row["owner"],
            expected_category=DeviceCategory(cat_raw) if cat_raw else None,
            expected_os=OSFamily(os_raw) if os_raw else None,
            trusted=bool(row["trusted"]),
            fingerprint_id=row["fingerprint_id"],
            last_ip=row["last_ip"],
            notes=row["notes"],
            first_seen=datetime.fromisoformat(str(row["first_seen"])),
            last_seen=datetime.fromisoformat(str(row["last_seen"])),
        )

    def get_by_mac(self, mac: str) -> TrustRecord | None:
        """Fetch trust record by normalized MAC."""
        normalized = normalize_mac(mac)
        if not normalized:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM known_devices WHERE mac = ?",
                (normalized,),
            ).fetchone()
        return self._row_to_trust_record(row) if row else None

    def get_by_fingerprint(self, fingerprint_id: str) -> TrustRecord | None:
        """Fetch trust record by secondary L7 fingerprint ID."""
        if not fingerprint_id:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM known_devices WHERE fingerprint_id = ? AND trusted = 1 LIMIT 1",
                (fingerprint_id,),
            ).fetchone()
        return self._row_to_trust_record(row) if row else None

    def list_all(self) -> list[TrustRecord]:
        """List all enrolled devices sorted by alias."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM known_devices ORDER BY alias ASC").fetchall()
        return [self._row_to_trust_record(r) for r in rows]

    def upsert(self, record: TrustRecord) -> None:
        """Insert or update a trusted/known device entry."""
        normalized = normalize_mac(record.mac)
        if not normalized:
            raise ValueError(f"MAC invalida: {record.mac}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO known_devices (
                    mac, alias, owner, expected_category, expected_os,
                    trusted, fingerprint_id, last_ip, notes, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    alias = excluded.alias,
                    owner = excluded.owner,
                    expected_category = COALESCE(
                        excluded.expected_category,
                        known_devices.expected_category
                    ),
                    expected_os = COALESCE(excluded.expected_os, known_devices.expected_os),
                    trusted = excluded.trusted,
                    fingerprint_id = COALESCE(
                        excluded.fingerprint_id,
                        known_devices.fingerprint_id
                    ),
                    last_ip = COALESCE(excluded.last_ip, known_devices.last_ip),
                    notes = COALESCE(excluded.notes, known_devices.notes),
                    last_seen = excluded.last_seen
                """,
                (
                    normalized,
                    record.alias,
                    record.owner,
                    record.expected_category.value if record.expected_category else None,
                    record.expected_os.value if record.expected_os else None,
                    1 if record.trusted else 0,
                    record.fingerprint_id,
                    record.last_ip,
                    record.notes,
                    record.first_seen.isoformat(),
                    record.last_seen.isoformat(),
                ),
            )

    def remove(self, mac: str) -> bool:
        """Delete a device from known_devices and its custom name."""
        normalized = normalize_mac(mac)
        if not normalized:
            return False
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM known_devices WHERE mac = ?", (normalized,))
            conn.execute("DELETE FROM device_names WHERE mac = ?", (normalized,))
            return cursor.rowcount > 0

    def set_device_alias(self, mac: str, alias: str, source: str = "manual") -> str:
        """Persist a custom device name independently from the trust baseline."""
        normalized = normalize_mac(mac)
        if not normalized:
            raise ValueError(f"MAC invalida: {mac}")
        cleaned = " ".join(alias.split()).strip()
        if not cleaned:
            raise ValueError("El nombre no puede estar vacio.")
        if len(cleaned) > 80:
            cleaned = cleaned[:80].rstrip()
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO device_names (mac, alias, source, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    alias = excluded.alias,
                    source = excluded.source,
                    updated_at = excluded.updated_at
                """,
                (normalized, cleaned, source, now, now),
            )
            conn.execute(
                "UPDATE known_devices SET alias = ? WHERE mac = ?",
                (cleaned, normalized),
            )
        return cleaned

    def get_device_alias(self, mac: str) -> str | None:
        """Return the custom name for a MAC, if one was assigned."""
        normalized = normalize_mac(mac)
        if not normalized:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT alias FROM device_names WHERE mac = ?",
                (normalized,),
            ).fetchone()
        if row and row["alias"]:
            return str(row["alias"])
        return None

    def record_scan(self, report: ScanReport) -> None:
        """Save scan summary and latest DeviceProfile snapshots."""
        now_iso = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_runs (
                    scan_id, started_at, completed_at, duration_seconds,
                    subnet_cidr, total_devices, authorized_count, intruder_count,
                    suspicious_count, network_json, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.scan_id,
                    report.started_at.isoformat(),
                    report.completed_at.isoformat(),
                    report.duration_seconds,
                    report.network.subnet_cidr,
                    report.total_devices,
                    report.authorized_count,
                    report.intruder_count,
                    report.suspicious_count,
                    json.dumps(report.network.model_dump(mode="json"), ensure_ascii=False),
                    report.model_dump_json(),
                ),
            )
            for dev in report.devices:
                conn.execute(
                    """
                    INSERT INTO device_observations (scan_id, ip, mac, observed_at, profile_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        report.scan_id,
                        dev.ip,
                        dev.mac,
                        now_iso,
                        json.dumps(dev.model_dump(mode="json"), ensure_ascii=False),
                    ),
                )
                if dev.mac:
                    conn.execute(
                        "UPDATE known_devices SET last_ip = ?, last_seen = ? WHERE mac = ?",
                        (dev.ip, now_iso, dev.mac),
                    )

    def get_last_device(self, identifier: str) -> DeviceProfile | None:
        """Look up the most recent observed DeviceProfile by IP or MAC."""
        norm_mac = normalize_mac(identifier)
        with self._connect() as conn:
            if norm_mac:
                row = conn.execute(
                    """
                    SELECT profile_json FROM device_observations
                    WHERE mac = ? ORDER BY id DESC LIMIT 1
                    """,
                    (norm_mac,),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT profile_json FROM device_observations
                    WHERE ip = ? ORDER BY id DESC LIMIT 1
                    """,
                    (identifier.strip(),),
                ).fetchone()
        if not row:
            return None
        profile = DeviceProfile.model_validate_json(str(row["profile_json"]))
        if profile.mac:
            alias = self.get_device_alias(profile.mac)
            if alias:
                profile.alias = alias
                profile.display_name = alias
                profile.name_source = "manual"
                profile.name_confidence = ConfidenceLevel.HIGH
        sanitize_profile_names(profile)
        return profile

    def get_first_seen(self, mac: str) -> datetime | None:
        """Return the earliest observation time for a MAC, including baseline records."""
        normalized = normalize_mac(mac)
        if not normalized:
            return None
        candidates: list[datetime] = []
        with self._connect() as conn:
            baseline = conn.execute(
                "SELECT first_seen FROM known_devices WHERE mac = ?",
                (normalized,),
            ).fetchone()
            observation = conn.execute(
                "SELECT MIN(observed_at) AS observed FROM device_observations WHERE mac = ?",
                (normalized,),
            ).fetchone()
        if baseline:
            parsed = _parse_datetime(str(baseline["first_seen"]))
            if parsed:
                candidates.append(parsed)
        if observation:
            observed_raw = observation["observed"]
            parsed_observed = _parse_datetime(str(observed_raw)) if observed_raw else None
            if parsed_observed:
                candidates.append(parsed_observed)
        return min(candidates) if candidates else None

    def get_last_seen(self, mac: str) -> datetime | None:
        """Return the latest observation time for a MAC, including baseline records."""
        normalized = normalize_mac(mac)
        if not normalized:
            return None
        candidates: list[datetime] = []
        with self._connect() as conn:
            baseline = conn.execute(
                "SELECT last_seen FROM known_devices WHERE mac = ?",
                (normalized,),
            ).fetchone()
            observation = conn.execute(
                "SELECT MAX(observed_at) AS observed FROM device_observations WHERE mac = ?",
                (normalized,),
            ).fetchone()
        if baseline:
            parsed = _parse_datetime(str(baseline["last_seen"]))
            if parsed:
                candidates.append(parsed)
        if observation:
            observed_raw = observation["observed"]
            parsed_observed = _parse_datetime(str(observed_raw)) if observed_raw else None
            if parsed_observed:
                candidates.append(parsed_observed)
        return max(candidates) if candidates else None

    def list_scan_runs(self, limit: int = 50) -> list[ScanRunSummary]:
        """Return recent scan summaries, newest first."""
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, started_at, completed_at, duration_seconds, subnet_cidr,
                       total_devices, authorized_count, intruder_count, suspicious_count
                FROM scan_runs ORDER BY completed_at DESC LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [
            ScanRunSummary(
                scan_id=str(row["scan_id"]),
                started_at=datetime.fromisoformat(str(row["started_at"])),
                completed_at=datetime.fromisoformat(str(row["completed_at"])),
                duration_seconds=float(row["duration_seconds"]),
                subnet_cidr=str(row["subnet_cidr"]),
                total_devices=int(row["total_devices"]),
                authorized_count=int(row["authorized_count"] or 0),
                intruder_count=int(row["intruder_count"] or 0),
                suspicious_count=int(row["suspicious_count"] or 0),
            )
            for row in rows
        ]

    def get_report(self, scan_id: str) -> ScanReport | None:
        """Return a persisted report, rebuilding legacy rows from observations if needed."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scan_runs WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
            if row is None:
                return None
            report_json = row["report_json"]
            if report_json:
                return ScanReport.model_validate_json(str(report_json))
            observations = conn.execute(
                """
                SELECT profile_json FROM device_observations
                WHERE scan_id = ? ORDER BY ip
                """,
                (scan_id,),
            ).fetchall()
        if not observations:
            return None
        devices = [
            DeviceProfile.model_validate_json(str(observation["profile_json"]))
            for observation in observations
        ]
        return ScanReport(
            scan_id=str(row["scan_id"]),
            started_at=datetime.fromisoformat(str(row["started_at"])),
            completed_at=datetime.fromisoformat(str(row["completed_at"])),
            duration_seconds=float(row["duration_seconds"]),
            network=NetworkContext(
                interface_name="Historico",
                local_ip="",
                local_mac=None,
                subnet_cidr=str(row["subnet_cidr"]),
                gateway_ip=None,
            ),
            total_devices=int(row["total_devices"]),
            authorized_count=int(row["authorized_count"] or 0),
            intruder_count=int(row["intruder_count"] or 0),
            suspicious_count=int(row["suspicious_count"] or 0),
            devices=devices,
        )

    def get_latest_report(self) -> ScanReport | None:
        """Return the most recent persisted report, including legacy rows."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT scan_id FROM scan_runs ORDER BY completed_at DESC LIMIT 10"
            ).fetchall()
        for row in rows:
            report = self.get_report(str(row["scan_id"]))
            if report is not None:
                return report
        return None

    def save_speed_test(self, result: SpeedTestResult) -> SpeedTestResult:
        """Persist a speed test result and return it with its database id."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO speed_tests (
                    tested_at, download_mbps, upload_mbps, ping_ms, jitter_ms,
                    isp, server_name, server_id, public_ip, source, duration_seconds,
                    engine, tool_version, packet_loss_percent, loaded_latency_ms,
                    data_used_mb, result_url
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.tested_at.isoformat(),
                    result.download_mbps,
                    result.upload_mbps,
                    result.ping_ms,
                    result.jitter_ms,
                    result.isp,
                    result.server_name,
                    result.server_id,
                    result.public_ip,
                    result.source,
                    result.duration_seconds,
                    result.engine,
                    result.tool_version,
                    result.packet_loss_percent,
                    result.loaded_latency_ms,
                    result.data_used_mb,
                    result.result_url,
                ),
            )
            result.id = int(cursor.lastrowid or 0)
        return result

    @staticmethod
    def _row_to_speed_test(row: sqlite3.Row) -> SpeedTestResult:
        return SpeedTestResult(
            id=int(row["id"]),
            tested_at=datetime.fromisoformat(str(row["tested_at"])),
            download_mbps=float(row["download_mbps"]),
            upload_mbps=float(row["upload_mbps"]),
            ping_ms=float(row["ping_ms"]),
            jitter_ms=float(row["jitter_ms"]),
            isp=row["isp"],
            server_name=row["server_name"],
            server_id=row["server_id"],
            public_ip=row["public_ip"],
            source=str(row["source"]),
            duration_seconds=float(row["duration_seconds"]),
            engine=str(row["engine"] or "native"),
            tool_version=row["tool_version"],
            packet_loss_percent=float(row["packet_loss_percent"])
            if row["packet_loss_percent"] is not None
            else None,
            loaded_latency_ms=float(row["loaded_latency_ms"])
            if row["loaded_latency_ms"] is not None
            else None,
            data_used_mb=float(row["data_used_mb"])
            if row["data_used_mb"] is not None
            else None,
            result_url=row["result_url"],
        )

    def list_speed_tests(self, limit: int = 50) -> list[SpeedTestResult]:
        """Return recent speed tests, newest first."""
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM speed_tests ORDER BY tested_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [self._row_to_speed_test(row) for row in rows]

    def get_latest_speed_test(self) -> SpeedTestResult | None:
        """Return the most recent speed test result."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM speed_tests ORDER BY tested_at DESC LIMIT 1"
            ).fetchone()
        return self._row_to_speed_test(row) if row else None
