"""SQLite repository for trusted device baselines and scan audit history."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from scanwifi.discovery.arp_table import normalize_mac
from scanwifi.domain.models import (
    DeviceCategory,
    DeviceProfile,
    OSFamily,
    ScanReport,
    TrustRecord,
)


class SqliteTrustRepository:
    """Persists known authorized devices, scan runs, and per-host inspection snapshots."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize(self) -> None:
        """Create database schema if not yet present."""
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
                """
            )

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
        """Delete a device from known_devices."""
        normalized = normalize_mac(mac)
        if not normalized:
            return False
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM known_devices WHERE mac = ?", (normalized,))
            return cursor.rowcount > 0

    def record_scan(self, report: ScanReport) -> None:
        """Save scan run summary and latest DeviceProfile snapshots."""
        now_iso = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_runs (
                    scan_id, started_at, completed_at, duration_seconds,
                    subnet_cidr, total_devices, intruder_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.scan_id,
                    report.started_at.isoformat(),
                    report.completed_at.isoformat(),
                    report.duration_seconds,
                    report.network.subnet_cidr,
                    report.total_devices,
                    report.intruder_count,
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
        return DeviceProfile.model_validate_json(str(row["profile_json"]))
