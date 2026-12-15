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
    assert "Software\\Classes\\scanwifi" in installer
    assert "-Mode service" in installer
    assert "-Protocol" in installer
    assert "Inicio automatico:       desactivado" in installer
    assert "startupShortcut.Save" not in installer


def test_uninstaller_removes_integration_and_preserves_data_by_default() -> None:
    uninstaller = (INSTALLER / "desinstalar.ps1").read_text(encoding="ascii")
    assert "Startup" in uninstaller
    assert "Uninstall\\ScanWiFiJoshBen" in uninstaller
    assert "Software\\Classes\\scanwifi" in uninstaller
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
    assert "ScanWiFiJoshBen-PWA.iss" in script
    assert "SkipInstaller" in script
    assert "CertificateThumbprint" in script
    assert "Set-AuthenticodeSignature" in script


def test_single_exe_installer_uses_signed_pwa_runtime_only() -> None:
    iss = (ROOT / "packaging" / "windows" / "ScanWiFiJoshBen-PWA.iss").read_text(encoding="utf-8")
    assert "PrivilegesRequired=lowest" in iss
    assert "DefaultDirName={localappdata}\\ScanWiFiJoshBen\\app" in iss
    assert "Type: files; Name: \"{userstartup}\\Scan WiFi JoshBen.lnk\"" in iss
    assert 'Name: "{userstartup}\\Scan WiFi JoshBen.lnk"; Filename:' not in iss
    assert 'Filename: "{app}\\runtime\\pythonw.exe"' in iss
    assert "-m scanwifi.desktop --no-browser --strict-port" in iss
    assert "pwa-open.ps1" in iss
    assert "-Mode app" in iss
    assert "-Mode install" in iss
    assert "-Mode service" in iss
    assert "Abrir Scan WiFi JoshBen" in iss
    assert "Instalar Scan WiFi JoshBen (abrir en Edge)" in iss
    assert "pwa-stop.ps1" in iss
    assert "ExtractTemporaryFile('pwa-stop.ps1')" in iss
    assert 'Filename: "{app}\\ScanWiFiJoshBen.exe"' not in iss
    assert "OutputDir={#MyOutputDir}" in iss
    assert "Software\\Classes\\scanwifi" in iss
    assert "URL Protocol" in iss
    assert "-Mode service -Protocol" in iss


def test_inno_helper_scripts_are_ascii_and_guard_smart_app_control() -> None:
    for name in ("pwa-open.ps1", "pwa-stop.ps1"):
        payload = (ROOT / "packaging" / "windows" / name).read_bytes()
        assert payload
        assert all(byte < 128 for byte in payload)

    stop_script = (ROOT / "packaging" / "windows" / "pwa-stop.ps1").read_text(encoding="ascii")
    assert "ScanWiFiJoshBen" in stop_script
    assert "Programs\\ScanWiFiJoshBen" in stop_script
    assert "Stop-Process" in stop_script
    assert "Startup" in stop_script

    open_script = (ROOT / "packaging" / "windows" / "pwa-open.ps1").read_text(encoding="ascii")
    assert "http://127.0.0.1:8765/api/health" in open_script
    assert "http://127.0.0.1:8765/?instalar=1" in open_script
    assert "msedge.exe" in open_script
    assert "ValidateSet(\"install\", \"app\", \"service\")" in open_script
    assert "--app=$baseUrl" in open_script
    assert "if ($Mode -eq \"service\") { exit 0 }" in open_script
    assert "Start-Process -FilePath $pythonw" in open_script


def test_msi_installer_builds_with_wix_and_avoids_unsigned_binary() -> None:
    script = BUILD_SCRIPT.read_text(encoding="utf-8")
    assert "wix314-binaries.zip" in script
    assert "6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31" in script
    assert "heat.exe" in script
    assert "candle.exe" in script
    assert "light.exe" in script
    assert "ScanWiFiJoshBen-PWA.wxs" in script
    assert "ScanWiFiJoshBen-Setup-$version.msi" in script
    assert "SkipMsi" in script

    wxs = (ROOT / "packaging" / "windows" / "ScanWiFiJoshBen-PWA.wxs").read_text(encoding="utf-8")
    assert 'InstallScope="perUser"' in wxs
    assert 'Platform="x64"' in wxs
    assert 'AllowSameVersionUpgrades="yes"' in wxs
    backend_command = (
        'ExeCommand="&quot;[INSTALLDIR]runtime\\pythonw.exe&quot; '
        '-m scanwifi.desktop --no-browser --strict-port"'
    )
    assert backend_command in wxs
    assert "pwa-open.ps1" in wxs
    assert "Abrir Scan WiFi JoshBen" in wxs
    assert "Instalar Scan WiFi JoshBen (abrir en Edge)" in wxs
    assert "-Mode app" in wxs
    assert "-Mode install" in wxs
    assert "-Mode service" in wxs
    assert "-Protocol &quot;%1&quot;" in wxs
    assert "Software\\Classes\\scanwifi" in wxs
    assert "URL Protocol" in wxs
    assert "StopBackendBeforeInstall" in wxs
    assert "StopBackendBeforeUninstall" in wxs
    assert 'Id="StartupFolder"' not in wxs
    assert 'Id="StartupShortcut"' not in wxs
    assert "StartupPwaShortcut" not in wxs
    assert "ScanWiFiJoshBen.exe" not in wxs


def test_windows_installers_subfolders_are_documented() -> None:
    leeme = (INSTALLER / "LEEME.txt").read_text(encoding="utf-8")
    docs = (ROOT / "docs" / "instalador-windows-pwa.md").read_text(encoding="utf-8")
    assert "exe\\ScanWiFiJoshBen-Setup" in leeme
    assert "msi\\ScanWiFiJoshBen-Setup" in leeme
    assert "instaladorwindows\\exe" in docs
    assert "instaladorwindows\\msi" in docs
