import { Clock3, Download, LogOut, RefreshCw, ScanLine, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import type { ViewKey } from "../types";

const PAGE_COPY: Record<ViewKey, { title: string; subtitle: string }> = {
  resumen: {
    title: "Centro de control de red",
    subtitle: "Visibilidad total de tu red local, dispositivos y velocidad de Internet.",
  },
  dispositivos: {
    title: "Dispositivos conectados",
    subtitle: "Inventario, evidencia técnica y control de confianza de cada equipo.",
  },
  wifi: {
    title: "Análisis Wi-Fi",
    subtitle: "Conexión actual, señal, canales y puntos de acceso cercanos.",
  },
  velocidad: {
    title: "Rendimiento de Internet",
    subtitle: "Test de bajada, subida, latencia y estabilidad contra Speedtest.net.",
  },
  video: {
    title: "Calidad de video",
    subtitle: "Capacidad sostenida de la red para streaming, videollamadas y video en vivo.",
  },
  historial: {
    title: "Historial de auditoría",
    subtitle: "Escaneos anteriores y evolución de la velocidad de tu conexión.",
  },
  ajustes: {
    title: "Ajustes y sistema",
    subtitle: "Motor de escaneo, catálogo de fabricantes, exportación y diagnóstico.",
  },
};

interface TopbarProps {
  view: ViewKey;
  refreshing: boolean;
  scanning: boolean;
  busy: boolean;
  canInstall: boolean;
  installingApp: boolean;
  canExit: boolean;
  exitingApp: boolean;
  onRefresh: () => void;
  onScan: () => void;
  onInstallApp: () => void;
  onOpenAppInfo: () => void;
  onExitApp: () => void;
}

export function Topbar({
  view,
  refreshing,
  scanning,
  busy,
  canInstall,
  installingApp,
  canExit,
  exitingApp,
  onRefresh,
  onScan,
  onInstallApp,
  onOpenAppInfo,
  onExitApp,
}: TopbarProps) {
  const [clock, setClock] = useState(() => new Date());
  useEffect(() => {
    const timer = window.setInterval(() => setClock(new Date()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const copy = PAGE_COPY[view];
  return (
    <header className="topbar">
      <div className="topbar__copy">
        <div className="topbar__eyebrow">
          <span className="live-dot" />
          Monitoreo local
          <span className="topbar__clock">
            <Clock3 size={13} />{" "}
            {clock.toLocaleTimeString("es-NI", {
              hour: "2-digit",
              minute: "2-digit",
              second: "2-digit",
            })}
          </span>
        </div>
        <h1>{copy.title}</h1>
        <p>{copy.subtitle}</p>
      </div>

      <div className="topbar__actions">
        <button
          type="button"
          className="icon-btn topbar__app-btn"
          onClick={onOpenAppInfo}
          aria-label="Aplicación y permisos"
          title="Aplicación y permisos"
        >
          <ShieldCheck size={17} />
        </button>
        {canInstall && (
          <button
            type="button"
            className="btn btn--ghost topbar__install-btn"
            onClick={onInstallApp}
            disabled={installingApp}
          >
            <Download size={16} />
            {installingApp ? "Instalando..." : "Instalar app"}
          </button>
        )}
        <button
          type="button"
          className="btn btn--ghost"
          onClick={onRefresh}
          disabled={refreshing || scanning}
        >
          <RefreshCw size={16} className={refreshing ? "spin" : ""} />
          Actualizar
        </button>
        <button
          type="button"
          className="btn btn--primary"
          onClick={onScan}
          disabled={busy}
        >
          <ScanLine size={17} />
          {scanning ? "Escaneando..." : "Escanear red"}
        </button>
        {canExit && (
          <button
            type="button"
            className="btn btn--ghost topbar__exit-btn"
            onClick={onExitApp}
            disabled={exitingApp}
            title="Cerrar Scan WiFi JoshBen y detener el servicio local"
          >
            <LogOut size={16} />
            {exitingApp ? "Cerrando..." : "Salir"}
          </button>
        )}
      </div>
    </header>
  );
}
