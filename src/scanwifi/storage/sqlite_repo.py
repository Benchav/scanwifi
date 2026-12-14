"""SQLite repository for trusted device baselines, scan history, and speed tests."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path

from scanwifi.discovery.arp_table import normalize_mac
from scanwifi.domain.models import (
    ConfidenceLevel,
    DeviceCategory,
    DeviceIdentityGroup,
    DeviceProfile,
    NetworkContext,
    OSFamily,
    ScanReport,
    ScanRunSummary,
    SpeedTestResult,
    TrustRecord,
    VideoQualityResult,
    VideoQualityTier,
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
                    identity_id TEXT,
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

                CREATE TABLE IF NOT EXISTS device_identities (
                    identity_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL DEFAULT '',
                    owner TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS video_tests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tested_at TEXT NOT NULL,
                    engine TEXT NOT NULL DEFAULT 'native-video-http',
                    server_name TEXT,
                    server_id TEXT,
                    isp TEXT,
                    public_ip TEXT,
                    sustained_download_mbps REAL NOT NULL,
                    peak_download_mbps REAL NOT NULL,
                    p10_download_mbps REAL NOT NULL,
                    sustained_upload_mbps REAL,
                    latency_idle_ms REAL NOT NULL,
                    latency_p95_ms REAL NOT NULL,
                    jitter_ms REAL NOT NULL,
                    loaded_latency_ms REAL,
                    latency_increase_ms REAL,
                    stability_score INTEGER NOT NULL DEFAULT 0,
                    confidence TEXT NOT NULL DEFAULT 'Media',
                    max_quality TEXT NOT NULL,
                    max_quality_key TEXT NOT NULL,
                    video_call_quality TEXT NOT NULL,
                    data_used_mb REAL NOT NULL DEFAULT 0,
                    duration_seconds REAL NOT NULL DEFAULT 0,
                    wifi_ssid TEXT,
                    wifi_band TEXT,
                    wifi_channel INTEGER,
                    wifi_signal_percent INTEGER,
                    wifi_rssi INTEGER,
                    wifi_link_rx_mbps REAL,
                    wifi_radio_type TEXT,
                    warnings_json TEXT NOT NULL DEFAULT '[]',
                    recommendations_json TEXT NOT NULL DEFAULT '[]',
                    tiers_json TEXT NOT NULL DEFAULT '[]',
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )
            self._ensure_column(conn, "known_devices", "identity_id", "TEXT")
            self._ensure_column(conn, "scan_runs", "authorized_count", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "scan_runs", "suspicious_count", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(
                conn,
                "scan_runs",
                "unrecognized_count",
                "INTEGER NOT NULL DEFAULT 0",
            )
            self._ensure_column(conn, "scan_runs", "network_json", "TEXT")
            self._ensure_column(conn, "scan_runs", "report_json", "TEXT")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_known_identity ON known_devices(identity_id)"
            )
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
            identity_id=row["identity_id"],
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
                    trusted, fingerprint_id, identity_id, last_ip, notes,
                    first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    identity_id = COALESCE(excluded.identity_id, known_devices.identity_id),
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
                    record.identity_id,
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
            row = conn.execute(
                "SELECT identity_id FROM known_devices WHERE mac = ?",
                (normalized,),
            ).fetchone()
            cursor = conn.execute("DELETE FROM known_devices WHERE mac = ?", (normalized,))
            conn.execute("DELETE FROM device_names WHERE mac = ?", (normalized,))
            if row is not None and row["identity_id"]:
                remaining = conn.execute(
                    "SELECT COUNT(*) AS total FROM known_devices WHERE identity_id = ?",
                    (row["identity_id"],),
                ).fetchone()
                if remaining is not None and int(remaining["total"]) == 0:
                    conn.execute(
                        "DELETE FROM device_identities WHERE identity_id = ?",
                        (row["identity_id"],),
                    )
            return cursor.rowcount > 0

    def set_device_alias(self, mac: str, alias: str, source: str = "manual") -> str:
        """Persist a custom device name and propagate it across linked MACs."""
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
            row = conn.execute(
                "SELECT identity_id FROM known_devices WHERE mac = ?",
                (normalized,),
            ).fetchone()
            identity_id = (
                str(row["identity_id"]) if row is not None and row["identity_id"] else None
            )
            targets = [normalized]
            if identity_id:
                members = conn.execute(
                    "SELECT mac FROM known_devices WHERE identity_id = ?",
                    (identity_id,),
                ).fetchall()
                targets = [str(member["mac"]) for member in members] or [normalized]
                if normalized not in targets:
                    targets.append(normalized)
            for target in targets:
                conn.execute(
                    """
                    INSERT INTO device_names (mac, alias, source, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(mac) DO UPDATE SET
                        alias = excluded.alias,
                        source = excluded.source,
                        updated_at = excluded.updated_at
                    """,
                    (target, cleaned, source, now, now),
                )
                conn.execute(
                    "UPDATE known_devices SET alias = ? WHERE mac = ?",
                    (cleaned, target),
                )
            if identity_id:
                conn.execute(
                    """
                    UPDATE device_identities
                    SET label = ?, updated_at = ?
                    WHERE identity_id = ?
                    """,
                    (cleaned, now, identity_id),
                )
        return cleaned

    def ensure_identity(
        self,
        mac: str,
        label: str | None = None,
        owner: str | None = None,
    ) -> str:
        """Return the identity for a known MAC, creating one when necessary."""
        normalized = normalize_mac(mac)
        if not normalized:
            raise ValueError(f"MAC invalida: {mac}")
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM known_devices WHERE mac = ?",
                (normalized,),
            ).fetchone()
            if row is None:
                raise ValueError(f"La MAC {normalized} no existe en el inventario.")
            existing_identity = row["identity_id"]
            clean_label = " ".join((label or "").split()).strip()
            if existing_identity:
                identity_id = str(existing_identity)
                if clean_label:
                    conn.execute(
                        "UPDATE device_identities "
                        "SET label = ?, updated_at = ? WHERE identity_id = ?",
                        (clean_label, now, identity_id),
                    )
                if owner is not None:
                    conn.execute(
                        "UPDATE device_identities "
                        "SET owner = ?, updated_at = ? WHERE identity_id = ?",
                        (owner, now, identity_id),
                    )
                return identity_id
            identity_id = uuid.uuid4().hex[:12]
            identity_label = clean_label or str(row["alias"] or "")
            identity_owner = owner if owner is not None else row["owner"]
            conn.execute(
                """
                INSERT INTO device_identities (identity_id, label, owner, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (identity_id, identity_label, identity_owner, now, now),
            )
            conn.execute(
                "UPDATE known_devices SET identity_id = ? WHERE mac = ?",
                (identity_id, normalized),
            )
            return identity_id

    def get_identity_macs(self, mac: str) -> list[str]:
        """Return all MACs that share an identity with the given MAC."""
        normalized = normalize_mac(mac)
        if not normalized:
            return []
        with self._connect() as conn:
            row = conn.execute(
                "SELECT identity_id FROM known_devices WHERE mac = ?",
                (normalized,),
            ).fetchone()
            if row is None or not row["identity_id"]:
                return []
            members = conn.execute(
                "SELECT mac FROM known_devices WHERE identity_id = ? ORDER BY mac",
                (row["identity_id"],),
            ).fetchall()
        return [str(member["mac"]) for member in members]

    def set_identity_trust(self, identity_id: str, trusted: bool) -> None:
        """Apply a block/authorize decision to every MAC of the same identity."""
        if not identity_id:
            return
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "UPDATE known_devices SET trusted = ?, last_seen = ? WHERE identity_id = ?",
                (1 if trusted else 0, now, identity_id),
            )

    def list_identities(self) -> list[DeviceIdentityGroup]:
        """Return known devices grouped by identity, including unlinked singletons."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM known_devices ORDER BY alias COLLATE NOCASE, mac"
            ).fetchall()
            identity_rows = conn.execute(
                "SELECT * FROM device_identities ORDER BY label COLLATE NOCASE"
            ).fetchall()
        identity_meta = {
            str(row["identity_id"]): (str(row["label"] or ""), row["owner"])
            for row in identity_rows
        }
        grouped: dict[str, list[TrustRecord]] = {}
        for row in rows:
            record = self._row_to_trust_record(row)
            key = record.identity_id or f"mac:{record.mac}"
            grouped.setdefault(key, []).append(record)
        groups: list[DeviceIdentityGroup] = []
        for key, members in grouped.items():
            if key.startswith("mac:"):
                record = members[0]
                groups.append(
                    DeviceIdentityGroup(
                        identity_id=None,
                        label=record.alias,
                        owner=record.owner,
                        trusted=record.trusted,
                        macs=[record.mac],
                        primary_mac=record.mac,
                        last_ip=record.last_ip,
                        expected_category=record.expected_category,
                        expected_os=record.expected_os,
                    )
                )
                continue
            meta_label, meta_owner = identity_meta.get(key, ("", None))
            label = next((member.alias for member in members if member.alias), meta_label)
            owner = next((member.owner for member in members if member.owner), meta_owner)
            last_ip = next((member.last_ip for member in members if member.last_ip), None)
            expected_category = next(
                (
                    member.expected_category
                    for member in members
                    if member.expected_category is not None
                ),
                None,
            )
            expected_os = next(
                (member.expected_os for member in members if member.expected_os is not None),
                None,
            )
            macs = sorted(member.mac for member in members)
            groups.append(
                DeviceIdentityGroup(
                    identity_id=key,
                    label=label,
                    owner=owner,
                    trusted=all(member.trusted for member in members),
                    macs=macs,
                    primary_mac=macs[0],
                    last_ip=last_ip,
                    expected_category=expected_category,
                    expected_os=expected_os,
                )
            )
        groups.sort(
            key=lambda group: (not group.trusted, group.label.casefold(), group.primary_mac)
        )
        return groups

    def update_report_snapshot(self, report: ScanReport) -> None:
        """Persist updated counts and resolved device names for an existing scan."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE scan_runs
                SET total_devices = ?, authorized_count = ?, intruder_count = ?,
                    suspicious_count = ?, unrecognized_count = ?, report_json = ?
                WHERE scan_id = ?
                """,
                (
                    report.total_devices,
                    report.authorized_count,
                    report.intruder_count,
                    report.suspicious_count,
                    report.unrecognized_count,
                    report.model_dump_json(),
                    report.scan_id,
                ),
            )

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
                    suspicious_count, unrecognized_count, network_json, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    report.unrecognized_count,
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
                       total_devices, authorized_count, intruder_count, suspicious_count,
                       unrecognized_count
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
                unrecognized_count=int(row["unrecognized_count"] or 0),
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
            unrecognized_count=int(row["unrecognized_count"] or 0),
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

    def save_video_test(self, result: VideoQualityResult) -> VideoQualityResult:
        """Persist a video quality measurement and return it with its database id."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO video_tests (
                    tested_at, engine, server_name, server_id, isp, public_ip,
                    sustained_download_mbps, peak_download_mbps, p10_download_mbps,
                    sustained_upload_mbps, latency_idle_ms, latency_p95_ms, jitter_ms,
                    loaded_latency_ms, latency_increase_ms, stability_score, confidence,
                    max_quality, max_quality_key, video_call_quality, data_used_mb,
                    duration_seconds, wifi_ssid, wifi_band, wifi_channel,
                    wifi_signal_percent, wifi_rssi, wifi_link_rx_mbps, wifi_radio_type,
                    warnings_json, recommendations_json, tiers_json, details_json
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    result.tested_at.isoformat(),
                    result.engine,
                    result.server_name,
                    result.server_id,
                    result.isp,
                    result.public_ip,
                    result.sustained_download_mbps,
                    result.peak_download_mbps,
                    result.p10_download_mbps,
                    result.sustained_upload_mbps,
                    result.latency_idle_ms,
                    result.latency_p95_ms,
                    result.jitter_ms,
                    result.loaded_latency_ms,
                    result.latency_increase_ms,
                    result.stability_score,
                    result.confidence.value,
                    result.max_quality,
                    result.max_quality_key,
                    result.video_call_quality,
                    result.data_used_mb,
                    result.duration_seconds,
                    result.wifi_ssid,
                    result.wifi_band,
                    result.wifi_channel,
                    result.wifi_signal_percent,
                    result.wifi_rssi,
                    result.wifi_link_rx_mbps,
                    result.wifi_radio_type,
                    json.dumps(result.warnings, ensure_ascii=False),
                    json.dumps(result.recommendations, ensure_ascii=False),
                    json.dumps(
                        [tier.model_dump(mode="json") for tier in result.tiers],
                        ensure_ascii=False,
                    ),
                    json.dumps(result.details, ensure_ascii=False),
                ),
            )
            result.id = int(cursor.lastrowid or 0)
        return result

    @staticmethod
    def _row_to_video_test(row: sqlite3.Row) -> VideoQualityResult:
        def load_json(raw: object, fallback: object) -> object:
            if not raw:
                return fallback
            try:
                return json.loads(str(raw))
            except (TypeError, ValueError):
                return fallback

        warnings_raw = load_json(row["warnings_json"], [])
        recommendations_raw = load_json(row["recommendations_json"], [])
        tiers_raw = load_json(row["tiers_json"], [])
        details_raw = load_json(row["details_json"], {})
        try:
            confidence = ConfidenceLevel(str(row["confidence"]))
        except ValueError:
            confidence = ConfidenceLevel.MEDIUM
        tiers = [
            VideoQualityTier.model_validate(item)
            for item in tiers_raw
            if isinstance(item, dict)
        ] if isinstance(tiers_raw, list) else []
        return VideoQualityResult(
            id=int(row["id"]),
            tested_at=datetime.fromisoformat(str(row["tested_at"])),
            engine=str(row["engine"] or "native-video-http"),
            server_name=row["server_name"],
            server_id=row["server_id"],
            isp=row["isp"],
            public_ip=row["public_ip"],
            sustained_download_mbps=float(row["sustained_download_mbps"]),
            peak_download_mbps=float(row["peak_download_mbps"]),
            p10_download_mbps=float(row["p10_download_mbps"]),
            sustained_upload_mbps=(
                float(row["sustained_upload_mbps"])
                if row["sustained_upload_mbps"] is not None
                else None
            ),
            latency_idle_ms=float(row["latency_idle_ms"]),
            latency_p95_ms=float(row["latency_p95_ms"]),
            jitter_ms=float(row["jitter_ms"]),
            loaded_latency_ms=(
                float(row["loaded_latency_ms"])
                if row["loaded_latency_ms"] is not None
                else None
            ),
            latency_increase_ms=(
                float(row["latency_increase_ms"])
                if row["latency_increase_ms"] is not None
                else None
            ),
            stability_score=int(row["stability_score"]),
            confidence=confidence,
            max_quality=str(row["max_quality"]),
            max_quality_key=str(row["max_quality_key"]),
            video_call_quality=str(row["video_call_quality"]),
            data_used_mb=float(row["data_used_mb"] or 0.0),
            duration_seconds=float(row["duration_seconds"] or 0.0),
            wifi_ssid=row["wifi_ssid"],
            wifi_band=row["wifi_band"],
            wifi_channel=int(row["wifi_channel"]) if row["wifi_channel"] is not None else None,
            wifi_signal_percent=(
                int(row["wifi_signal_percent"])
                if row["wifi_signal_percent"] is not None
                else None
            ),
            wifi_rssi=int(row["wifi_rssi"]) if row["wifi_rssi"] is not None else None,
            wifi_link_rx_mbps=(
                float(row["wifi_link_rx_mbps"])
                if row["wifi_link_rx_mbps"] is not None
                else None
            ),
            wifi_radio_type=row["wifi_radio_type"],
            warnings=[str(item) for item in warnings_raw] if isinstance(warnings_raw, list) else [],
            recommendations=(
                [str(item) for item in recommendations_raw]
                if isinstance(recommendations_raw, list)
                else []
            ),
            tiers=tiers,
            details=details_raw if isinstance(details_raw, dict) else {},
        )

    def list_video_tests(self, limit: int = 50) -> list[VideoQualityResult]:
        """Return recent video quality tests, newest first."""
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM video_tests ORDER BY tested_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [self._row_to_video_test(row) for row in rows]

    def get_latest_video_test(self) -> VideoQualityResult | None:
        """Return the most recent video quality test result."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM video_tests ORDER BY tested_at DESC LIMIT 1"
            ).fetchone()
        return self._row_to_video_test(row) if row else None
