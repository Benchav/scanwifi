import { Cable, Globe2, RefreshCw, Router, ShieldCheck, Wifi } from "lucide-react";
import type { NetworkOverview } from "../types";
import { formatMbps } from "../utils";

interface NetworkCardProps {
  network: NetworkOverview | null;
  lookingUpPublic: boolean;
  onLookupPublic: () => void;
}

export function NetworkCard({ network, lookingUpPublic, onLookupPublic }: NetworkCardProps) {
  if (!network) {
    return (
      <article className="panel">
        <div className="panel__header">
          <div>
            <span className="panel__eyebrow">Red local</span>
            <h3>Información de conexión</h3>
          </div>
        </div>
        <div className="empty-state empty-state--small">Detectando interfaz de red...</div>
      </article>
    );
  }

  const wifi = network.wifi;
  return (
    <article className="panel network-card">
      <div className="panel__header">
        <div>
          <span className="panel__eyebrow">Red local</span>
          <h3>{wifi.connected ? wifi.ssid : network.interface_name}</h3>
        </div>
        <span className={`badge ${wifi.connected ? "badge--authorized" : "badge--unverified"}`}>
          <ShieldCheck size={13} /> {wifi.connected ? "Conectado" : "LAN"}
        </span>
      </div>

      <div className="network-card__hero">
        <div className="signal-orbit">
          <div className="signal-orbit__ring" />
          <div className="signal-orbit__ring signal-orbit__ring--2" />
          <div className="signal-orbit__value">{wifi.signal_percent ?? 0}%</div>
          <Wifi size={20} className="signal-orbit__icon" />
        </div>
        <div className="network-card__hero-copy">
          <strong>{network.isp ?? "Proveedor de Internet"}</strong>
          <span>
            {network.public_ip ??
              (lookingUpPublic ? "Consultando IP pública..." : "IP pública no consultada")}
          </span>
          {!network.public_ip && (
            <button
              type="button"
              className="text-btn network-card__lookup"
              onClick={onLookupPublic}
              disabled={lookingUpPublic}
              title="Consulta explícita a Speedtest.net para obtener IP pública y proveedor"
            >
              <RefreshCw size={13} className={lookingUpPublic ? "spin" : ""} />
              {lookingUpPublic ? "Consultando..." : "Consultar IP pública"}
            </button>
          )}
          <div className="network-card__chips">
            <span>{wifi.band ?? "LAN"}</span>
            <span>Canal {wifi.channel ?? "—"}</span>
            <span>{wifi.radio_type ?? "—"}</span>
            {wifi.multi_band && <span className="chip chip--accent">Multi-banda</span>}
          </div>
        </div>
      </div>

      <div className="network-card__meter">
        <div className="meter">
          <span style={{ width: `${wifi.signal_percent ?? 0}%` }} />
        </div>
        <div className="network-card__meter-labels">
          <span>RSSI {wifi.rssi ?? "—"} dBm</span>
          <span>{wifi.authentication ?? "Seguridad no detectada"}</span>
        </div>
      </div>

      <div className="network-grid">
        <div className="network-grid__item">
          <Router size={15} />
          <span>Gateway</span>
          <strong>{network.gateway_ip ?? "—"}</strong>
        </div>
        <div className="network-grid__item">
          <Cable size={15} />
          <span>IP local</span>
          <strong>{network.local_ip}</strong>
        </div>
        <div className="network-grid__item">
          <Globe2 size={15} />
          <span>Subred</span>
          <strong>{network.subnet_cidr}</strong>
        </div>
        <div className="network-grid__item">
          <Cable size={15} />
          <span>Enlace</span>
          <strong>
            {formatMbps(wifi.link_rx_mbps)} / {formatMbps(wifi.link_tx_mbps)} Mbps
          </strong>
        </div>
        {network.dns_servers.length > 0 && (
          <div className="network-grid__item network-grid__item--wide">
            <Globe2 size={15} />
            <span>Servidores DNS</span>
            <strong>{network.dns_servers.join(" · ")}</strong>
          </div>
        )}
      </div>
    </article>
  );
}
