"""Regression tests: external tools must never open console windows under pythonw."""

from __future__ import annotations

import asyncio
import os
import subprocess
from pathlib import Path

import pytest

from scanwifi.discovery import active_sweep, arp_table, network_info
from scanwifi.process_utils import hidden_process_creationflags
from scanwifi.web import app as web_app
from scanwifi.web import speedtest, wifi


def _expected_flags() -> int:
    if os.name == "nt":
        return int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
    return 0


def test_hidden_process_creationflags_matches_platform() -> None:
    assert hidden_process_creationflags() == _expected_flags()


def test_icmp_ping_passes_creationflags(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    class FakeProcess:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"TTL=64", b""

    async def fake_create_subprocess_exec(*args: object, **kwargs: object) -> FakeProcess:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    alive, ttl = asyncio.run(active_sweep._icmp_ping("192.0.2.10"))
    assert alive is True
    assert ttl == 64
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["creationflags"] == _expected_flags()


def test_windows_network_commands_pass_creationflags(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append({"args": args, **kwargs})
        return subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout="0.0.0.0          0.0.0.0         192.168.1.1     192.168.1.10    35\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert network_info._detect_windows_gateway("192.168.1.10") == "192.168.1.1"
    assert calls and calls[0]["creationflags"] == _expected_flags()


def test_arp_and_npcap_and_wifi_commands_pass_creationflags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, object]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append({"args": args, **kwargs})
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    arp_table.read_arp_table("192.168.1.0/24")
    monkeypatch.setattr(web_app.platform, "system", lambda: "Windows")
    web_app._npcap_present()
    wifi._run_netsh("show", "interfaces")
    assert len(calls) == 3
    for call in calls:
        assert call["creationflags"] == _expected_flags()


def test_cli_version_passes_creationflags(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    captured: dict[str, object] = {}

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout="Speedtest by Ookla 1.2.0\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    version = speedtest._cli_version(tmp_path / "speedtest.exe")
    assert version is not None
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["creationflags"] == _expected_flags()
