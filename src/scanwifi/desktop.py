"""Windows desktop launcher for the packaged Scan WiFi JoshBen executable."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import json
import logging
import logging.handlers
import os
import platform
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

from scanwifi import __version__

APP_NAME = "Scan WiFi JoshBen"
APP_ID = "ScanWiFiJoshBen"
MUTEX_PREFIX = "Local\\ScanWiFiJoshBen"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_PORT_ATTEMPTS = 25
STARTUP_TIMEOUT_SECONDS = 30.0


def default_data_dir() -> Path:
    """Return the per-user writable data directory for the desktop app."""
    if platform.system().lower() == "windows":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return Path(base) / APP_ID
    return Path.home() / f".{APP_ID.lower()}"


def _port_is_available(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind((host, port))
        except OSError:
            return False
        return True


def find_free_port(host: str, preferred: int) -> int:
    """Find a free local TCP port starting from the preferred value."""
    last_error: OSError | None = None
    for port in range(preferred, preferred + MAX_PORT_ATTEMPTS):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind((host, port))
            except OSError as exc:
                last_error = exc
                continue
            return port
    raise RuntimeError(
        f"No se encontro un puerto libre entre {preferred} y "
        f"{preferred + MAX_PORT_ATTEMPTS - 1}: {last_error or 'ocupado'}"
    )


def _instance_file(data_dir: Path) -> Path:
    return data_dir / "instance.json"


def _read_instance_port(data_dir: Path) -> int | None:
    path = _instance_file(data_dir)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    try:
        port = int(payload.get("port", 0))
    except (TypeError, ValueError):
        return None
    if 1024 <= port <= 65535:
        return port
    return None


def _write_instance_file(data_dir: Path, host: str, port: int) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "pid": os.getpid(),
        "host": host,
        "port": port,
        "url": f"http://{host}:{port}",
        "version": __version__,
    }
    path = _instance_file(data_dir)
    temp_path = path.with_suffix(".tmp")
    temp_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    temp_path.replace(path)


def _remove_instance_file(data_dir: Path, port: int) -> None:
    path = _instance_file(data_dir)
    if not path.is_file():
        return
    if _read_instance_port(data_dir) != port:
        return
    with contextlib.suppress(OSError):
        path.unlink()


def _health_ok(host: str, port: int, timeout: float = 1.0) -> bool:
    url = f"http://{host}:{port}/api/health"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return bool(response.status == 200)
    except (OSError, ValueError, urllib.error.URLError):
        return False


def _wait_for_existing_instance(data_dir: Path, timeout: float = 5.0) -> str | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        port = _read_instance_port(data_dir)
        if port is not None and _health_ok(DEFAULT_HOST, port, timeout=0.6):
            return f"http://{DEFAULT_HOST}:{port}"
        time.sleep(0.2)
    return None


def _mutex_name(data_dir: Path) -> str:
    """Return a per-data-directory mutex name so diagnostics can use separate profiles."""
    normalized = os.path.normcase(str(data_dir.resolve()))
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return f"{MUTEX_PREFIX}-{digest}"


def _acquire_instance_mutex(data_dir: Path) -> tuple[bool, Any | None]:
    """Acquire a Windows named mutex so only one instance runs per data directory."""
    if platform.system().lower() != "windows":
        return True, None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        handle = kernel32.CreateMutexW(None, False, _mutex_name(data_dir))
        if not handle:
            return True, None
        already_exists = ctypes.get_last_error() == 183
        return not already_exists, handle
    except (OSError, AttributeError):
        return True, None


def _release_instance_mutex(handle: Any | None) -> None:
    if handle is None or platform.system().lower() != "windows":
        return
    with contextlib.suppress(OSError, AttributeError):
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        kernel32.CloseHandle(handle)


def _show_message_box(title: str, message: str) -> None:
    if platform.system().lower() != "windows":
        print(f"{title}: {message}", file=sys.stderr)
        return
    with contextlib.suppress(OSError, AttributeError):
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.MessageBoxW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_uint,
        ]
        user32.MessageBoxW.restype = ctypes.c_int
        user32.MessageBoxW(None, message, title, 0x10)


def setup_logging(data_dir: Path, console: bool) -> Path:
    """Configure file logging and protect windowed mode from missing stdio."""
    log_dir = data_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "app.log"

    if sys.stdout is None or sys.stderr is None:
        fallback_stream = open(log_file, "a", encoding="utf-8")  # noqa: SIM115
        if sys.stdout is None:
            sys.stdout = fallback_stream
        if sys.stderr is None:
            sys.stderr = fallback_stream

    handlers: list[logging.Handler] = [
        logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=2_000_000,
            backupCount=3,
            encoding="utf-8",
        )
    ]
    if console:
        handlers.append(logging.StreamHandler(sys.stdout))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )
    # Scans generate many HTTP requests; keep app.log focused on lifecycle and errors.
    for noisy_logger in ("httpx", "httpcore", "urllib3"):
        logging.getLogger(noisy_logger).setLevel(logging.WARNING)
    return log_file


def _resource_icon_candidates(
    desktop_file: Path | None = None,
    bundle_root: str | Path | None = None,
    executable: str | Path | None = None,
) -> list[Path]:
    """Return icon locations for repo, PyInstaller, and installed PWA layouts."""
    module_path = (desktop_file or Path(__file__)).resolve()
    package_dir = module_path.parent
    candidates: list[Path] = []

    if bundle_root is not None:
        resolved_bundle = Path(bundle_root)
        candidates.append(resolved_bundle / "packaging" / "windows" / "scanwifi.ico")
        candidates.append(resolved_bundle / "scanwifi" / "assets" / "scanwifi.ico")

    # Icon shipped inside the scanwifi package (wheel, PWA runtime, source tree).
    candidates.append(package_dir / "assets" / "scanwifi.ico")
    candidates.append(package_dir / "scanwifi.ico")

    parents = module_path.parents
    if len(parents) > 2:
        # Repo layout: src/scanwifi/desktop.py -> repo/packaging/windows/scanwifi.ico
        candidates.append(parents[2] / "packaging" / "windows" / "scanwifi.ico")
    if len(parents) > 4:
        # PWA install layout: app/runtime/Lib/site-packages/scanwifi/desktop.py
        candidates.append(parents[4] / "assets" / "scanwifi.ico")

    if executable is not None:
        exe_dir = Path(executable).resolve().parent
        # Installed PWA: app/runtime/pythonw.exe -> app/assets/scanwifi.ico
        candidates.append(exe_dir.parent / "assets" / "scanwifi.ico")
        candidates.append(exe_dir / "assets" / "scanwifi.ico")
        candidates.append(exe_dir / "packaging" / "windows" / "scanwifi.ico")

    return candidates


def _resource_icon_path() -> Path:
    candidates = _resource_icon_candidates(
        desktop_file=Path(__file__),
        bundle_root=getattr(sys, "_MEIPASS", None),
        executable=sys.executable,
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def _open_path(path: Path) -> None:
    if platform.system().lower() == "windows":
        with contextlib.suppress(OSError):
            os.startfile(str(path))
            return
    with contextlib.suppress(OSError):
        webbrowser.open(path.as_uri())


class DesktopServer:
    """Owns the embedded Uvicorn server thread and lifecycle."""

    def __init__(
        self,
        data_dir: Path,
        host: str = DEFAULT_HOST,
        preferred_port: int = DEFAULT_PORT,
        strict_port: bool = False,
    ) -> None:
        self.data_dir = data_dir
        self.host = host
        self.preferred_port = preferred_port
        self.strict_port = strict_port
        self.port = preferred_port
        self.url = f"http://{host}:{preferred_port}"
        self._server: Any | None = None
        self._thread: threading.Thread | None = None
        self._application: Any | None = None
        self._tray_icon: Any | None = None
        self._exit_event = threading.Event()

    @property
    def exit_requested(self) -> bool:
        return self._exit_event.is_set()

    def attach_tray(self, icon: Any) -> None:
        self._tray_icon = icon

    def request_exit(self) -> None:
        """Request a clean exit of the HTTP server and tray message loop."""
        if self._exit_event.is_set():
            return
        self._exit_event.set()
        logging.getLogger("scanwifi.desktop").info("Cierre solicitado desde el panel o bandeja")
        server = self._server
        if server is not None:
            server.should_exit = True
        icon = self._tray_icon
        if icon is not None:
            with contextlib.suppress(Exception):
                icon.stop()

    def start(self) -> str:
        import uvicorn

        from scanwifi.web.app import create_app

        self._exit_event.clear()
        data_dir = self.data_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        if self.strict_port:
            if not _port_is_available(self.host, self.preferred_port):
                raise RuntimeError(
                    f"El puerto {self.preferred_port} esta ocupado por otra aplicacion. "
                    "Cierrala y vuelve a intentar."
                )
            self.port = self.preferred_port
        else:
            self.port = find_free_port(self.host, self.preferred_port)
        self.url = f"http://{self.host}:{self.port}"
        db_path = data_dir / "scanwifi.db"
        application = create_app(db_path=db_path, exit_callback=self.request_exit)
        self._application = application
        config = uvicorn.Config(
            application,
            host=self.host,
            port=self.port,
            log_config=None,
            access_log=False,
            log_level="info",
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(
            target=self._server.run,
            name="scanwifi-uvicorn",
            daemon=True,
        )
        self._thread.start()

        deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if self._thread is not None and not self._thread.is_alive():
                raise RuntimeError(
                    "El servidor local se detuvo antes de iniciar. Revisa logs/app.log."
                )
            if self._server.started or _health_ok(self.host, self.port, timeout=0.5):
                _write_instance_file(self.data_dir, self.host, self.port)
                logging.getLogger("scanwifi.desktop").info(
                    "Panel local disponible en %s (datos: %s)",
                    self.url,
                    self.data_dir,
                )
                return self.url
            time.sleep(0.15)
        self.stop()
        raise RuntimeError("El servidor local tardo demasiado en iniciar. Revisa logs/app.log.")

    def stop(self) -> None:
        server = self._server
        if server is not None:
            server.should_exit = True
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=8.0)
        application = self._application
        if application is not None:
            lifecycle = getattr(application.state, "lifecycle", None)
            if lifecycle is not None:
                lifecycle.shutdown()
            self._application = None
        self._server = None
        self._thread = None
        _remove_instance_file(self.data_dir, self.port)


def run_tray(server: DesktopServer) -> None:
    """Run the system tray icon; blocking until the user chooses Exit."""
    import pystray
    from PIL import Image

    icon_image = Image.open(_resource_icon_path()).convert("RGBA")

    def on_open(icon: Any, item: Any) -> None:
        del icon, item
        webbrowser.open(server.url)

    def on_open_data(icon: Any, item: Any) -> None:
        del icon, item
        _open_path(server.data_dir)

    def on_restart(icon: Any, item: Any) -> None:
        del item
        logger = logging.getLogger("scanwifi.desktop")
        logger.info("Reinicio solicitado desde bandeja")
        try:
            server.stop()
            url = server.start()
            webbrowser.open(url)
            with contextlib.suppress(Exception):
                icon.notify(f"Servicio reiniciado en {url}", APP_NAME)
        except Exception as exc:
            logger.exception("No se pudo reiniciar el servidor local: %s", exc)
            _show_message_box(APP_NAME, f"No se pudo reiniciar el servicio local.\n\n{exc}")

    def on_quit(icon: Any, item: Any) -> None:
        del icon, item
        logging.getLogger("scanwifi.desktop").info("Solicitado cierre desde bandeja")
        server.request_exit()

    menu = pystray.Menu(
        pystray.MenuItem("Abrir panel", on_open, default=True),
        pystray.MenuItem("Abrir carpeta de datos", on_open_data),
        pystray.MenuItem("Reiniciar servicio", on_restart),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Detener y salir", on_quit),
    )
    icon = pystray.Icon(APP_ID, icon_image, APP_NAME, menu)
    server.attach_tray(icon)
    icon.run()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=APP_ID, description=f"{APP_NAME} (Windows desktop)")
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="Interfaz local (por defecto 127.0.0.1).",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Puerto local preferido.")
    parser.add_argument(
        "--strict-port",
        action="store_true",
        help="Fallar si el puerto preferido esta ocupado (necesario para la PWA instalada).",
    )
    parser.add_argument("--data-dir", type=Path, default=None, help="Carpeta de datos alternativa.")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="No abrir el navegador automaticamente.",
    )
    parser.add_argument(
        "--no-tray",
        action="store_true",
        help="Ejecutar servidor en primer plano sin bandeja (diagnostico/pruebas).",
    )
    parser.add_argument("--version", action="store_true", help="Mostrar version y salir.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.version:
        with contextlib.suppress(OSError):
            print(f"{APP_NAME} {__version__}")
        return 0

    data_dir = (args.data_dir or default_data_dir()).expanduser().resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    log_file = setup_logging(data_dir, console=args.no_tray)
    logger = logging.getLogger("scanwifi.desktop")
    logger.info("Iniciando %s %s (datos=%s, logs=%s)", APP_NAME, __version__, data_dir, log_file)

    acquired, mutex_handle = _acquire_instance_mutex(data_dir)
    if not acquired:
        existing_url = _wait_for_existing_instance(data_dir)
        if existing_url is not None and not args.no_browser:
            webbrowser.open(existing_url)
        logger.info("Instancia existente detectada: %s", existing_url or "no disponible")
        _release_instance_mutex(mutex_handle)
        return 0

    server = DesktopServer(
        data_dir,
        host=args.host,
        preferred_port=args.port,
        strict_port=args.strict_port,
    )
    try:
        url = server.start()
        if not args.no_browser:
            webbrowser.open(url)
        if args.no_tray:
            with contextlib.suppress(OSError):
                print(f"{APP_NAME} disponible en {url}")
                print("Presiona Ctrl+C para detener.")
            try:
                while not server.exit_requested:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                logger.info("Detencion solicitada por teclado")
            finally:
                server.stop()
            return 0
        try:
            run_tray(server)
        except Exception as exc:
            logger.exception("No se pudo iniciar la bandeja del sistema: %s", exc)
            _show_message_box(
                APP_NAME,
                "No se pudo iniciar el icono de bandeja del sistema.\n"
                f"El panel sigue disponible en {url}\n\nDetalle: {exc}",
            )
            if not args.no_browser:
                webbrowser.open(url)
            try:
                while not server.exit_requested:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                pass
            finally:
                server.stop()
        return 0
    except Exception as exc:
        logger.exception("Fallo al iniciar la aplicacion")
        if args.no_tray:
            with contextlib.suppress(OSError):
                print(f"Error al iniciar: {exc}", file=sys.stderr)
        else:
            _show_message_box(APP_NAME, f"No se pudo iniciar {APP_NAME}.\n\n{exc}")
        return 1
    finally:
        server.stop()
        _release_instance_mutex(mutex_handle)


if __name__ == "__main__":
    raise SystemExit(main())
