# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for the Windows desktop build."""

from __future__ import annotations

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve().parents[1]
SRC = ROOT / "src"
WIN = ROOT / "packaging" / "windows"

hiddenimports = [
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.loops.asyncio",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "uvicorn.lifespan.off",
    "pystray",
    "pystray._win32",
    "PIL.Image",
    "PIL.ImageDraw",
    "scanwifi.desktop",
    "scanwifi.web.app",
]
hiddenimports += collect_submodules("zeroconf")

a = Analysis(
    [str(SRC / "scanwifi" / "desktop.py")],
    pathex=[str(SRC)],
    binaries=[],
    datas=[
        (str(SRC / "scanwifi" / "web" / "static"), "scanwifi/web/static"),
        (str(SRC / "scanwifi" / "assets"), "scanwifi/assets"),
        (str(WIN / "scanwifi.ico"), "packaging/windows"),
    ],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tkinter",
        "pytest",
        "mypy",
        "ruff",
        "IPython",
    ],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="ScanWiFiJoshBen",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(WIN / "scanwifi.ico"),
    version=str(WIN / "version_info.txt"),
    manifest=str(WIN / "app.manifest"),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="ScanWiFiJoshBen",
)
