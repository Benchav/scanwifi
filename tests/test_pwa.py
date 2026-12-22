"""Tests for the installable PWA shell served by the local FastAPI app."""

from __future__ import annotations

import json
import struct
from pathlib import Path

from fastapi.testclient import TestClient

from scanwifi import __version__
from scanwifi.web.app import create_app

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "scanwifi" / "web" / "static"
PUBLIC = ROOT / "frontend" / "public"


def test_pwa_manifest_route_and_metadata(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "scanwifi.db", static_dir=STATIC)
    with TestClient(app) as client:
        response = client.get("/manifest.webmanifest")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/manifest+json")
    assert "no-cache" in response.headers["cache-control"]
    manifest = response.json()
    assert manifest["name"] == "Scan WiFi JoshBen"
    assert manifest["short_name"] == "Scan WiFi"
    assert manifest["lang"] == "es"
    assert manifest["start_url"] == "/"
    assert manifest["scope"] == "/"
    assert manifest["display"] == "standalone"
    purposes = {(icon["sizes"], icon["purpose"]) for icon in manifest["icons"]}
    assert ("192x192", "any") in purposes
    assert ("512x512", "any") in purposes
    assert ("192x192", "maskable") in purposes
    assert ("512x512", "maskable") in purposes
    assert manifest["shortcuts"]


def test_service_worker_route_headers_and_safety(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "scanwifi.db", static_dir=STATIC)
    with TestClient(app) as client:
        response = client.get("/sw.js")

    assert response.status_code == 200
    assert "javascript" in response.headers["content-type"]
    assert "no-cache" in response.headers["cache-control"]
    assert response.headers["service-worker-allowed"] == "/"
    body = response.text
    assert 'const CACHE_PREFIX = "scanwifi-shell-"' in body
    assert f'const CACHE_REVISION = "{__version__}-' in body
    assert "const CACHE_NAME = `${CACHE_PREFIX}${CACHE_REVISION}`;" in body
    assert 'url.pathname.startsWith("/api/")' in body
    assert "CORE_ASSETS" in body
    assert 'cache: "reload"' in body
    assert ".catch(" in body
    assert "Response.error()" in body


def test_index_exposes_pwa_tags_and_assets(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "scanwifi.db", static_dir=STATIC)
    with TestClient(app) as client:
        index = client.get("/")
        assert index.status_code == 200
        html = index.text
        assert 'rel="manifest" href="/manifest.webmanifest"' in html
        assert 'name="theme-color"' in html
        assert 'rel="apple-touch-icon"' in html
        assert "beforeinstallprompt" in html

        for asset in (
            "/favicon.svg",
            "/icons/icon-192.png",
            "/icons/icon-512.png",
            "/icons/icon-maskable-192.png",
            "/icons/icon-maskable-512.png",
            "/icons/apple-touch-icon.png",
        ):
            asset_response = client.get(asset)
            assert asset_response.status_code == 200, asset
            assert len(asset_response.content) > 100, asset


def test_pwa_icons_have_expected_dimensions() -> None:
    expected = {
        "icon-192.png": 192,
        "icon-512.png": 512,
        "icon-maskable-192.png": 192,
        "icon-maskable-512.png": 512,
        "apple-touch-icon.png": 180,
    }
    for source_dir in (PUBLIC / "icons", STATIC / "icons"):
        for name, size in expected.items():
            payload = (source_dir / name).read_bytes()
            assert payload[:8] == b"\x89PNG\r\n\x1a\n", name
            width, height = struct.unpack(">II", payload[16:24])
            assert (width, height) == (size, size), name


def test_manifest_public_and_static_are_aligned() -> None:
    public_manifest = json.loads((PUBLIC / "manifest.webmanifest").read_text(encoding="utf-8"))
    static_manifest = json.loads((STATIC / "manifest.webmanifest").read_text(encoding="utf-8"))
    assert public_manifest == static_manifest
    assert (PUBLIC / "sw.js").read_text(encoding="utf-8") == (
        STATIC / "sw.js"
    ).read_text(encoding="utf-8")


def test_service_worker_registration_bypasses_http_cache() -> None:
    main_tsx = (ROOT / "frontend" / "src" / "main.tsx").read_text(encoding="utf-8")
    assert 'updateViaCache: "none"' in main_tsx
    assert "registration.update()" in main_tsx
    assert "controllerchange" in main_tsx
