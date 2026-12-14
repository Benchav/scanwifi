"""Tests for the Windows desktop launcher helpers and embedded server lifecycle."""

from __future__ import annotations

import json
import platform
import socket
from pathlib import Path

import httpx
import pytest

from scanwifi import __version__, desktop


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_default_data_dir_uses_localappdata_on_windows(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(desktop.platform, "system", lambda: "Windows")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    assert desktop.default_data_dir() == tmp_path / "ScanWiFiJoshBen"


def test_find_free_port_skips_occupied_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        occupied = int(listener.getsockname()[1])

        selected = desktop.find_free_port("127.0.0.1", occupied)

    assert selected != occupied
    assert selected >= occupied
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", selected))


def test_instance_file_roundtrip(tmp_path: Path) -> None:
    data_dir = tmp_path / "profile"
    desktop._write_instance_file(data_dir, "127.0.0.1", 8799)

    payload = json.loads((data_dir / "instance.json").read_text(encoding="utf-8"))
    assert payload["port"] == 8799
    assert payload["url"] == "http://127.0.0.1:8799"
    assert payload["version"] == __version__
    assert desktop._read_instance_port(data_dir) == 8799

    desktop._remove_instance_file(data_dir, 9999)
    assert (data_dir / "instance.json").exists()
    desktop._remove_instance_file(data_dir, 8799)
    assert not (data_dir / "instance.json").exists()


def test_instance_file_ignores_corrupt_payload(tmp_path: Path) -> None:
    path = tmp_path / "instance.json"
    path.write_text("{not-json", encoding="utf-8")
    assert desktop._read_instance_port(tmp_path) is None

    path.write_text(json.dumps({"port": "invalid"}), encoding="utf-8")
    assert desktop._read_instance_port(tmp_path) is None

    path.write_text(json.dumps({"port": 80}), encoding="utf-8")
    assert desktop._read_instance_port(tmp_path) is None


def test_mutex_blocks_second_instance_for_same_profile(tmp_path: Path) -> None:
    if platform.system().lower() != "windows":
        pytest.skip("Windows named mutex test")

    profile = tmp_path / "profile"
    first_ok, first_handle = desktop._acquire_instance_mutex(profile)
    second_ok = True
    second_handle = None
    try:
        assert first_ok is True
        second_ok, second_handle = desktop._acquire_instance_mutex(profile)
        assert second_ok is False
        # A separate data directory represents an independent diagnostic profile.
        other_ok, other_handle = desktop._acquire_instance_mutex(tmp_path / "other-profile")
        try:
            assert other_ok is True
        finally:
            desktop._release_instance_mutex(other_handle)
    finally:
        desktop._release_instance_mutex(second_handle)
        desktop._release_instance_mutex(first_handle)


def test_embedded_server_starts_serves_panel_and_stops(tmp_path: Path) -> None:
    port = _free_local_port()
    server = desktop.DesktopServer(tmp_path, host="127.0.0.1", preferred_port=port)

    url = server.start()
    try:
        assert url == f"http://127.0.0.1:{port}"
        assert desktop._health_ok("127.0.0.1", port)
        assert desktop._read_instance_port(tmp_path) == port

        response = httpx.get(f"{url}/", timeout=5.0)
        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        health = httpx.get(f"{url}/api/health", timeout=5.0)
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["version"] == __version__
    finally:
        server.stop()

    assert desktop._read_instance_port(tmp_path) is None
    assert not desktop._health_ok("127.0.0.1", port, timeout=0.3)


def test_parser_defaults_and_version(
    capsys: pytest.CaptureFixture[str],
) -> None:
    args = desktop.build_parser().parse_args([])
    assert args.host == "127.0.0.1"
    assert args.port == 8765
    assert args.no_browser is False
    assert args.no_tray is False

    assert desktop.main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out
