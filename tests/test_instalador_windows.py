"""Static checks for the `instaladorwindows` PWA installer package."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "instaladorwindows"
BUILD_SCRIPT = ROOT / "scripts" / "build_instaladorwindows.ps1"


def test_installer_scripts_exist_and_are_ascii() -> None:
    for name in (
        "Instalar-ScanWiFi.cmd",
        "Desinstalar-ScanWiFi.cmd",
        "instalar.ps1",
        "desinstalar.ps1",
        "LEEME.txt",
    ):
        payload = (INSTALLER / name).read_bytes()
        assert payload, name
        if name.endswith((".cmd", ".ps1")):
            assert all(byte < 128 for byte in payload), f"{name} debe ser ASCII para PowerShell 5.1"


def test_installer_uses_local_data_and_strict_port() -> None:
    installer = (INSTALLER / "instalar.ps1").read_text(encoding="ascii")
    assert "LOCALAPPDATA" in installer
    assert "ScanWiFiJoshBen" in installer
    assert "--strict-port" in installer
    assert "--no-browser" in installer
    assert "Scan WiFi JoshBen.lnk" in installer
    assert "UninstallString" in installer
    assert "Python Software Foundation" in installer
    assert "robocopy" in installer
    assert "https://" not in installer.lower()


def test_uninstaller_removes_integration_and_preserves_data_by_default() -> None:
    uninstaller = (INSTALLER / "desinstalar.ps1").read_text(encoding="ascii")
    assert "Startup" in uninstaller
    assert "Uninstall\\ScanWiFiJoshBen" in uninstaller
    assert "Historial y datos locales conservados" in uninstaller
    assert "RemoveData" in uninstaller


def test_builder_script_pins_official_python_runtime() -> None:
    script = BUILD_SCRIPT.read_text(encoding="utf-8")
    assert 'pyVersion = "3.12.10"' in script
    assert "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3" in script
    assert "Python Software Foundation" in script
    assert "--platform win_amd64 --python-version 3.12" in script
    assert 'Filter "*.pyd"' in script
    assert "instaladorwindows" in script
    assert "scanwifi.web.app" in script
    assert "_resource_icon_path" in script
    assert "icon-ok" in script


def test_windows_exe_installer_subfolder_is_documented() -> None:
    leeme = (INSTALLER / "LEEME.txt").read_text(encoding="utf-8")
    docs = (ROOT / "docs" / "instalador-windows-pwa.md").read_text(encoding="utf-8")
    assert "exe\\ScanWiFiJoshBen-Setup" in leeme
    assert "instaladorwindows\\exe" in docs
