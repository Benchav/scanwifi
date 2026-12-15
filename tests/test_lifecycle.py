"""Tests for desktop app exit and frontend presence lifecycle."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from scanwifi.web.app import create_app
from scanwifi.web.lifecycle import AppLifecycle


def test_cli_mode_does_not_expose_exit(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "cli.db", static_dir=tmp_path / "no-static")
    try:
        with TestClient(app) as client:
            health = client.get("/api/health")
            assert health.status_code == 200
            assert health.json()["can_exit"] is False

            heartbeat = client.post("/api/app/presence/heartbeat", params={"client_id": "abc"})
            assert heartbeat.status_code == 200
            assert heartbeat.json()["tracked"] is False

            exit_response = client.post(
                "/api/app/exit",
                headers={"X-ScanWiFi-Action": "exit"},
            )
            assert exit_response.status_code == 409
    finally:
        app.state.lifecycle.shutdown()


def test_exit_endpoint_validates_header_origin_and_runs_callback(tmp_path: Path) -> None:
    called = threading.Event()
    app = create_app(
        db_path=tmp_path / "desktop.db",
        static_dir=tmp_path / "no-static",
        exit_callback=called.set,
    )
    try:
        with TestClient(app) as client:
            health = client.get("/api/health")
            assert health.json()["can_exit"] is True

            missing_header = client.post("/api/app/exit")
            assert missing_header.status_code == 400

            bad_origin = client.post(
                "/api/app/exit",
                headers={"X-ScanWiFi-Action": "exit", "Origin": "https://example.com"},
            )
            assert bad_origin.status_code == 403

            valid = client.post(
                "/api/app/exit",
                headers={"X-ScanWiFi-Action": "exit", "Origin": "http://127.0.0.1:8765"},
            )
            assert valid.status_code == 200
            assert valid.json()["ok"] is True
            assert called.wait(timeout=2.0)
            assert valid.json()["message"]
    finally:
        app.state.lifecycle.shutdown()


def test_presence_leave_exits_only_after_last_client_and_can_be_cancelled() -> None:
    called = threading.Event()
    lifecycle = AppLifecycle(
        exit_callback=called.set,
        leave_grace_seconds=0.2,
        stale_seconds=10.0,
        exit_delay_seconds=0.05,
        watchdog_interval_seconds=0.05,
        startup_idle_seconds=0,
    )
    try:
        assert lifecycle.heartbeat("client-a") is True
        assert lifecycle.heartbeat("client-b") is True
        assert lifecycle.leave("client-a") is True
        time.sleep(0.35)
        assert not called.is_set()

        # Leaving the last client schedules exit, but a reload can cancel it.
        assert lifecycle.leave("client-b") is True
        time.sleep(0.05)
        assert lifecycle.heartbeat("client-c") is True
        time.sleep(0.35)
        assert not called.is_set()

        assert lifecycle.leave("client-c") is True
        assert called.wait(timeout=2.0)
    finally:
        lifecycle.shutdown()


def test_presence_stale_watchdog_exits_after_unclean_browser_close() -> None:
    called = threading.Event()
    lifecycle = AppLifecycle(
        exit_callback=called.set,
        leave_grace_seconds=0.05,
        stale_seconds=0.1,
        exit_delay_seconds=0.05,
        watchdog_interval_seconds=0.03,
        startup_idle_seconds=0,
    )
    try:
        assert lifecycle.heartbeat("client-crashed") is True
        assert called.wait(timeout=2.0)
    finally:
        lifecycle.shutdown()


def test_startup_idle_exits_if_no_frontend_connects() -> None:
    called = threading.Event()
    lifecycle = AppLifecycle(
        exit_callback=called.set,
        exit_delay_seconds=0.05,
        startup_idle_seconds=0.15,
    )
    try:
        assert called.wait(timeout=2.0)
    finally:
        lifecycle.shutdown()


def test_startup_idle_is_cancelled_when_frontend_connects() -> None:
    called = threading.Event()
    lifecycle = AppLifecycle(
        exit_callback=called.set,
        leave_grace_seconds=0.1,
        exit_delay_seconds=0.05,
        startup_idle_seconds=0.15,
    )
    try:
        assert lifecycle.heartbeat("connected-tab") is True
        time.sleep(0.35)
        assert not called.is_set()
    finally:
        lifecycle.shutdown()


def test_presence_endpoints_track_client_in_desktop_mode(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "presence.db",
        static_dir=tmp_path / "no-static",
        exit_callback=lambda: None,
    )
    try:
        with TestClient(app) as client:
            hb = client.post("/api/app/presence/heartbeat", params={"client_id": "tab-1"})
            assert hb.status_code == 200
            assert hb.json()["tracked"] is True
            leave = client.post("/api/app/presence/leave", params={"client_id": "tab-1"})
            assert leave.status_code == 200
            assert leave.json()["tracked"] is True
    finally:
        app.state.lifecycle.shutdown()
