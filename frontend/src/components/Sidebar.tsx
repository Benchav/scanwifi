import {
  Activity,
  Gauge,
  History,
  LayoutDashboard,
  MonitorPlay,
  Router,
  Settings2,
  ShieldCheck,
  Smartphone,
  Wifi,
} from "lucide-react";
import type { NetworkOverview, ViewKey } from "../types";
import { formatMbps } from "../utils";

const NAV_ITEMS: Array<{
  key: ViewKey;
  label: string;
  icon: typeof LayoutDashboard;
}> = [
  { key: "resumen", label: "Resumen", icon: LayoutDashboard },
  { key: "dispositivos", label: "Dispositivos", icon: Smartphone },
  { key: "wifi", label: "Wi-Fi", icon: Wifi },
  { key: "velocidad", label: "Velocidad", icon: Gauge },
  { key: "video", label: "Video", icon: MonitorPlay },
  { key: "historial", label: "Historial", icon: History },
  { key: "ajustes", label: "Ajustes", icon: Settings2 },
];

interface SidebarProps {
  active: ViewKey;
  onChange: (view: ViewKey) => void;
  network: NetworkOverview | null;
  busy: boolean;
}

export function Sidebar({ active, onChange, network, busy }: SidebarProps) {
  const wifi = network?.wifi;
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand__mark" aria-hidden="true">
          <span className="brand__ring brand__ring--one" />
          <span className="brand__ring brand__ring--two" />
          <span className="brand__sweep" />
          <span className="brand__dot" />
        </div>
        <div className="brand__copy">
          <span className="brand__name">Scan WiFi</span>
          <span className="brand__accent">JoshBen</span>
        </div>
      </div>

      <div className="sidebar__section-label">Panel de control</div>
      <nav className="nav" aria-label="Navegación principal">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.key}
              type="button"
              className={`nav__item ${active === item.key ? "nav__item--active" : ""}`}
              onClick={() => onChange(item.key)}
            >
              <Icon size={18} strokeWidth={1.9} />
              <span>{item.label}</span>
              {active === item.key && <span className="nav__indicator" />}
            </button>
          );
        })}
      </nav>

      <div className="sidebar__status">
        <div className="status-card">
          <div className="status-card__row">
            <div className={`status-dot ${busy ? "status-dot--busy" : "status-dot--online"}`} />
            <span>{busy ? "Operación en curso" : "Motor disponible"}</span>
          </div>
          <div className="status-card__divider" />
          <div className="status-card__row status-card__row--muted">
            <ShieldCheck size={15} />
            <span>Servidor local seguro</span>
          </div>
        </div>

        {wifi?.connected ? (
          <div className="wifi-mini">
            <div className="wifi-mini__head">
              <Wifi size={17} />
              <span>{wifi.ssid}</span>
            </div>
            <div className="wifi-mini__meta">
              <span>{wifi.band ?? "Wi-Fi"}</span>
              <span>{wifi.signal_percent ?? 0}%</span>
            </div>
            <div className="meter meter--small">
              <span style={{ width: `${wifi.signal_percent ?? 0}%` }} />
            </div>
            <div className="wifi-mini__rates">
              <span>
                <Activity size={13} /> {formatMbps(wifi.link_rx_mbps)} Mbps
              </span>
              <span>
                <Router size={13} /> {wifi.channel ? `Canal ${wifi.channel}` : "—"}
              </span>
            </div>
          </div>
        ) : (
          <div className="wifi-mini wifi-mini--muted">
            <Wifi size={17} />
            <span>Sin conexión Wi-Fi detectada</span>
          </div>
        )}
      </div>
    </aside>
  );
}
