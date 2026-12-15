"""Privacy and open-source signing readiness checks."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from fastapi.testclient import TestClient

from scanwifi.domain.models import NetworkContext
from scanwifi.web.app import create_app
from scanwifi.web.schemas import WifiStatus

ROOT = Path(__file__).resolve().parents[1]


def test_network_public_ip_lookup_is_explicit_opt_in(tmp_path: Path, monkeypatch) -> None:
    calls = {"count": 0}

    async def fake_public_info() -> dict[str, str]:
        calls["count"] += 1
        return {"ip": "203.0.113.9", "isp": "Proveedor de prueba"}

    context = NetworkContext(
        interface_name="Wi-Fi",
        local_ip="192.168.50.10",
        local_mac="AA:BB:CC:DD:EE:10",
        subnet_cidr="192.168.50.0/24",
        gateway_ip="192.168.50.1",
    )
    monkeypatch.setattr("scanwifi.web.app.detect_network_context", lambda: context)
    monkeypatch.setattr(
        "scanwifi.web.app.get_wifi_status",
        lambda include_nearby=True, force=False: WifiStatus(
            connected=True,
            interface_name="Wi-Fi",
            ssid="TestNet",
        ),
    )
    monkeypatch.setattr("scanwifi.web.app.detect_dns_servers", lambda: ["192.168.50.1"])
    monkeypatch.setattr("scanwifi.web.app.get_public_client_info", fake_public_info)

    app = create_app(db_path=tmp_path / "privacy.db", static_dir=tmp_path / "no-static")
    with TestClient(app) as client:
        normal = client.get("/api/network")
        assert normal.status_code == 200
        assert normal.json()["public_ip"] is None
        assert calls["count"] == 0

        explicit = client.get("/api/network", params={"include_public": "true"})
        assert explicit.status_code == 200
        payload = explicit.json()
        assert payload["public_ip"] == "203.0.113.9"
        assert payload["isp"] == "Proveedor de prueba"
        assert calls["count"] == 1


def test_open_source_license_and_signing_policies_exist() -> None:
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text
    assert "Permission is hereby granted" in license_text

    policy = (ROOT / "docs" / "code-signing-policy.md").read_text(encoding="utf-8")
    required_phrase = (
        "Free code signing provided by SignPath.io, certificate by SignPath Foundation."
    )
    assert required_phrase in policy
    assert "Aprobadores" in policy
    assert "windows-latest" in policy

    privacy = (ROOT / "docs" / "privacy.md").read_text(encoding="utf-8")
    assert (
        "This program will not transfer any information to other networked systems unless "
        "specifically requested by the user or the person installing or operating it."
    ) in privacy
    assert "Consultar IP pública" in privacy
    assert "Speedtest" in privacy
    assert "No se guardan" in privacy or "nunca se guardan" in privacy

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/code-signing-policy.md" in readme
    assert "docs/privacy.md" in readme
    assert "docs/signpath-application.md" in readme


def test_signpath_artifact_configuration_matches_installer_metadata() -> None:
    xml_path = ROOT / "signpath" / "ScanWiFiJoshBen-Setup.artifact-configuration.xml"
    root = ET.parse(xml_path).getroot()
    namespace = {"sp": "http://signpath.io/artifact-configuration/v1"}
    assert root.tag == "{http://signpath.io/artifact-configuration/v1}artifact-configuration"

    param = root.find("sp:parameters/sp:parameter", namespace)
    assert param is not None
    assert param.attrib["name"] == "version"
    assert param.attrib["required"] == "true"

    pe_file = root.find("sp:pe-file", namespace)
    assert pe_file is not None
    assert pe_file.attrib["path"] == "ScanWiFiJoshBen-Setup-*.exe"
    assert pe_file.attrib["product-name"] == "Scan WiFi JoshBen"
    assert pe_file.attrib["company-name"] == "Scan WiFi JoshBen"
    assert pe_file.attrib["product-version"] == "${version}"
    assert pe_file.attrib["file-version"] == "${version}"
    assert pe_file.attrib["original-filename"] == "ScanWiFiJoshBen-Setup-${version}.exe"
    assert pe_file.find("sp:authenticode-sign", namespace) is not None


def test_signpath_release_workflow_is_wired_and_conditional() -> None:
    workflow = (ROOT / ".github" / "workflows" / "release-signpath.yml").read_text(
        encoding="utf-8"
    )
    assert "tags:" in workflow
    assert '"v*"' in workflow
    assert "actions/upload-artifact@v7" in workflow
    assert "archive: false" in workflow
    assert "signpath/github-action-submit-signing-request@v3" in workflow
    assert "secrets['SIGNPATH_API_TOKEN']" in workflow
    assert "vars['SIGNPATH_ORGANIZATION_ID']" in workflow
    assert "vars['SIGNPATH_PROJECT_SLUG']" in workflow
    assert "vars['SIGNPATH_SIGNING_POLICY_SLUG']" in workflow
    assert "vars['SIGNPATH_ARTIFACT_CONFIGURATION_SLUG']" in workflow
    assert "vars.SIGNPATH_" not in workflow
    assert "secrets.SIGNPATH_" not in workflow
    assert "skip-decompress: true" in workflow
    assert 'version: "${{ steps.version.outputs.version }}"' in workflow
    assert "wait-for-completion-timeout-in-seconds: 3600" in workflow
    assert "Get-AuthenticodeSignature" in workflow
    assert '"release", "create"' in workflow
    assert "& gh @releaseArgs" in workflow
    assert "actions: read" in workflow
    assert "contents: write" in workflow
    assert "pull_request" not in workflow
    assert "windows-latest" in workflow


def test_frontend_has_on_demand_backend_reconnect_screen() -> None:
    screen = (
        ROOT / "frontend" / "src" / "components" / "ServiceOfflineScreen.tsx"
    ).read_text(encoding="utf-8")
    assert "scanwifi://start" in screen
    assert "Iniciar servicio y conectar" in screen
    lifecycle = (ROOT / "frontend" / "src" / "hooks" / "useAppLifecycle.ts").read_text(
        encoding="utf-8"
    )
    assert '"/api/health"' in lifecycle
    assert "window.location.reload()" in lifecycle
    assert "backendOnline" in lifecycle


def test_frontend_uses_explicit_public_ip_lookup() -> None:
    api = (ROOT / "frontend" / "src" / "api.ts").read_text(encoding="utf-8")
    assert "include_public=true" in api
    component = (ROOT / "frontend" / "src" / "components" / "NetworkCard.tsx").read_text(
        encoding="utf-8"
    )
    assert "Consultar IP pública" in component
    assert "onLookupPublic" in component
