"""Consistency checks for Windows packaging metadata and build assets."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from scanwifi import __version__

ROOT = Path(__file__).resolve().parents[1]
WIN = ROOT / "packaging" / "windows"


def _version_tuple() -> str:
    return f"{__version__}.0"


def test_project_versions_are_aligned() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__

    package_json = json.loads((ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    assert package_json["version"] == __version__

    lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
    assert lock["version"] == __version__
    assert lock["packages"][""]["version"] == __version__


def test_windows_optional_dependencies_exist() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    extras = pyproject["project"]["optional-dependencies"]
    windows = " ".join(extras["windows"]).lower()
    assert "pyinstaller" in windows
    assert "pystray" in windows
    assert "pillow" in windows


def test_windows_version_metadata_matches_project_version() -> None:
    version_info = (WIN / "version_info.txt").read_text(encoding="utf-8")
    numeric = _version_tuple()
    assert f"filevers=({numeric.replace('.', ', ')})" in version_info
    assert f"prodvers=({numeric.replace('.', ', ')})" in version_info
    assert f"u'{numeric}'" in version_info
    assert "040900b0" not in version_info
    assert "[3082, 1200]" in version_info

    manifest = (WIN / "app.manifest").read_text(encoding="utf-8")
    assert f'version="{numeric}"' in manifest

    installer = (WIN / "ScanWiFiJoshBen.iss").read_text(encoding="utf-8")
    assert f'#define MyAppVersion "{__version__}"' in installer
    assert f'#define MyAppVersionNumeric "{numeric}"' in installer
    assert "VersionInfoVersion={#MyAppVersionNumeric}" in installer
    assert "PrivilegesRequired=lowest" in installer
    assert "ArchitecturesAllowed=x64compatible" in installer


def test_windows_icon_and_spec_are_present() -> None:
    icon = WIN / "scanwifi.ico"
    assert icon.is_file()
    assert icon.read_bytes()[:4] == b"\x00\x00\x01\x00"

    spec = (WIN / "scanwifi.spec").read_text(encoding="utf-8")
    assert '"desktop.py"' in spec
    assert "scanwifi/web/static" in spec
    assert "packaging/windows" in spec
    assert "console=False" in spec
    assert "pystray._win32" in spec


def test_workflow_and_build_script_cover_smoke_tests() -> None:
    workflow = (ROOT / ".github" / "workflows" / "build-windows-exe.yml").read_text(
        encoding="utf-8"
    )
    assert "instal_windows" in workflow
    assert "scripts/build_windows.ps1" in workflow
    assert "/api/health" in workflow
    assert "Smoke test" in workflow

    script = (ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
    assert "CertificateThumbprint" in script
    assert "Set-AuthenticodeSignature" in script
    assert "SHA256SUMS" in script
    assert "ScanWiFiJoshBen-Setup" in script
