import {
  Antenna,
  Check,
  Copy,
  EyeOff,
  KeyRound,
  LockKeyhole,
  QrCode,
  RadioTower,
  RefreshCw,
  Signal,
  Wifi,
} from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api";
import type { NetworkOverview, WifiCredentials } from "../types";
import { formatMbps, formatTime, signalClass } from "../utils";

interface WifiViewProps {
  network: NetworkOverview | null;
  refreshing: boolean;
  onRefresh: () => void;
}

const CHANNEL_ORDER = [1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161];

export function WifiView({ network, refreshing, onRefresh }: WifiViewProps) {
  const wifi = network?.wifi;
  const currentSsid = wifi?.ssid ?? null;
  const [credentials, setCredentials] = useState<WifiCredentials | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [showQr, setShowQr] = useState(false);
  const [credentialsLoading, setCredentialsLoading] = useState(false);
  const [credentialsError, setCredentialsError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setCredentials(null);
    setShowPassword(false);
    setShowQr(false);
    setCredentialsError(null);
    setCopied(false);
  }, [currentSsid]);

  if (!wifi) {
    return <div className="empty-state">Detectando información Wi-Fi...</div>;
  }

  const loadCredentials = async (mode: "password" | "qr") => {
    setCredentialsError(null);
    let current = credentials;
    if (!current) {
      setCredentialsLoading(true);
      try {
        current = await api.wifiCredentials();
        setCredentials(current);
      } catch (error) {
        setCredentialsError(
          error instanceof Error ? error.message : "No se pudo leer la contraseña Wi-Fi.",
        );
        setCredentialsLoading(false);
        return;
      }
      setCredentialsLoading(false);
    }
    if (mode === "password") setShowPassword(true);
    else setShowQr(true);
  };

  const hideCredentials = () => {
    setCredentials(null);
    setShowPassword(false);
    setShowQr(false);
    setCredentialsError(null);
    setCopied(false);
  };

  const copyPassword = async () => {
    if (!credentials?.password) return;
    try {
      await navigator.clipboard.writeText(credentials.password);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCredentialsError("No se pudo copiar la contraseña al portapapeles.");
    }
  };

  const networks = [...wifi.networks].sort(
    (a, b) => (b.signal_percent ?? 0) - (a.signal_percent ?? 0),
  );
  const channels = new Map<number, number>();
  for (const item of networks) {
    if (item.channel) channels.set(item.channel, (channels.get(item.channel) ?? 0) + 1);
  }
  if (wifi.channel) channels.set(wifi.channel, Math.max(1, channels.get(wifi.channel) ?? 1));
  const maxChannel = Math.max(1, ...channels.values());
  const orderedChannels = [...new Set([...CHANNEL_ORDER, ...channels.keys()])].sort(
    (a, b) => a - b,
  );

  return (
    <div className="view-stack">
      <div className="view-toolbar">
        <div>
          <span className="panel__eyebrow">Adaptador inalámbrico</span>
          <h2>{wifi.interface_name ?? "Interfaz Wi-Fi"}</h2>
          <p>{wifi.description ?? "Información del adaptador no disponible"}</p>
        </div>
        <button type="button" className="btn btn--ghost" onClick={onRefresh} disabled={refreshing}>
          <RefreshCw size={16} className={refreshing ? "spin" : ""} />
          Escanear AP cercanos
        </button>
      </div>

      <div className="wifi-grid">
        <article className="panel wifi-current">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Conexión actual</span>
              <h3>{wifi.ssid ?? "Sin SSID"}</h3>
            </div>
            <span className={`badge ${wifi.connected ? "badge--authorized" : "badge--unverified"}`}>
              {wifi.connected ? "Conectado" : "Desconectado"}
            </span>
          </div>

          <div className="wifi-current__body">
            <div className={`wifi-orb ${signalClass(wifi.signal_percent)}`}>
              <div className="wifi-orb__pulse" />
              <Wifi size={34} />
              <strong>{wifi.signal_percent ?? 0}%</strong>
              <span>señal</span>
            </div>
            <div className="wifi-current__details">
              <div>
                <span>Banda</span>
                <strong>{wifi.band ?? "—"}</strong>
              </div>
              <div>
                <span>Canal</span>
                <strong>{wifi.channel ?? "—"}</strong>
              </div>
              <div>
                <span>Radio</span>
                <strong>{wifi.radio_type ?? "—"}</strong>
              </div>
              <div>
                <span>RSSI</span>
                <strong>{wifi.rssi ? `${wifi.rssi} dBm` : "—"}</strong>
              </div>
              <div>
                <span>Seguridad</span>
                <strong>{wifi.authentication ?? "—"}</strong>
              </div>
              <div>
                <span>Cifrado</span>
                <strong>{wifi.encryption ?? "—"}</strong>
              </div>
            </div>
          </div>

          <div className="wifi-current__rates">
            <div>
              <span>Recepción</span>
              <strong>{formatMbps(wifi.link_rx_mbps)} Mbps</strong>
            </div>
            <div>
              <span>Transmisión</span>
              <strong>{formatMbps(wifi.link_tx_mbps)} Mbps</strong>
            </div>
            <div>
              <span>BSSID</span>
              <strong>{wifi.bssid ?? "—"}</strong>
            </div>
            <div>
              <span>Red multi-banda</span>
              <strong>
                {wifi.multi_band ? `Sí (${wifi.available_bands.join(" / ")})` : "No detectada"}
              </strong>
            </div>
          </div>
          <div className="panel__footnote">
            Última lectura: {formatTime(wifi.scanned_at)}. La banda por dispositivo remoto requiere
            acceso a la tabla de clientes del router.
          </div>
        </article>

        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Espectro local</span>
              <h3>Ocupación de canales</h3>
            </div>
            <span className="badge badge--gateway">
              <Signal size={13} /> {networks.length} BSSID
            </span>
          </div>
          <div className="channel-chart">
            {orderedChannels.map((channel) => {
              const count = channels.get(channel) ?? 0;
              const height = count === 0 ? 3 : 18 + (count / maxChannel) * 82;
              return (
                <div className="channel-bar" key={channel}>
                  <div className="channel-bar__track">
                    <span
                      className={`channel-bar__fill ${channel === wifi.channel ? "is-current" : ""}`}
                      style={{ height: `${height}%` }}
                    />
                  </div>
                  <span>{channel}</span>
                </div>
              );
            })}
          </div>
          <div className="panel__footnote">
            La barra resaltada es el canal de tu conexión actual. Los canales 1, 6 y 11 no se
            solapan en 2.4 GHz.
          </div>
        </article>
      </div>

      <article className="panel wifi-credentials">
        <div className="panel__header">
          <div>
            <span className="panel__eyebrow">Acceso rápido</span>
            <h3>Contraseña Wi-Fi y código QR</h3>
          </div>
          <LockKeyhole size={18} />
        </div>
        <p className="panel-copy">
          La contraseña se lee bajo demanda desde este equipo o desde el router conectado. No se
          guarda en la base de datos, reportes ni archivos temporales.
        </p>
        <div className="export-row">
          <button
            type="button"
            className="btn btn--violet"
            onClick={() => void loadCredentials("password")}
            disabled={credentialsLoading}
          >
            <KeyRound size={16} />
            {credentialsLoading ? "Leyendo..." : "Mostrar contraseña"}
          </button>
          <button
            type="button"
            className="btn btn--primary"
            onClick={() => void loadCredentials("qr")}
            disabled={credentialsLoading}
          >
            <QrCode size={16} /> Mostrar código QR
          </button>
          {credentials && (
            <button type="button" className="btn btn--ghost" onClick={hideCredentials}>
              <EyeOff size={16} /> Ocultar
            </button>
          )}
        </div>
        {credentialsError && <div className="drawer__note">{credentialsError}</div>}
        {credentials && (
          <div className="wifi-credentials__content">
            {showPassword && (
              <div className="wifi-password-row">
                <div>
                  <span>Contraseña de {credentials.ssid}</span>
                  <strong className="mono">
                    {credentials.password || "(red abierta, sin contraseña)"}
                  </strong>
                </div>
                {credentials.password && (
                  <button
                    type="button"
                    className="btn btn--ghost btn--small"
                    onClick={() => void copyPassword()}
                    aria-label="Copiar contraseña"
                  >
                    {copied ? <Check size={14} /> : <Copy size={14} />}{" "}
                    {copied ? "Copiada" : "Copiar"}
                  </button>
                )}
              </div>
            )}
            {showQr && (
              <div className="wifi-qr-card">
                <img
                  src={credentials.qr_svg_data_uri}
                  alt={`Código QR para conectar a ${credentials.ssid}`}
                />
                <div>
                  <span className="panel__eyebrow">Red Wi-Fi</span>
                  <strong>{credentials.ssid}</strong>
                  <p>
                    Escanea este código desde la cámara o Ajustes → Wi-Fi de tu teléfono para
                    conectarte.
                  </p>
                  <em>El código contiene la contraseña Wi-Fi. No lo compartas ni lo publiques.</em>
                  <small>
                    Fuente:{" "}
                    {credentials.source === "router"
                      ? "Router configurado"
                      : "Perfil Wi-Fi de este equipo"}
                  </small>
                </div>
              </div>
            )}
          </div>
        )}
      </article>

      <article className="panel">
        <div className="panel__header">
          <div>
            <span className="panel__eyebrow">Puntos de acceso cercanos</span>
            <h3>Redes visibles</h3>
          </div>
          <span className="badge badge--unverified">
            <RadioTower size={13} /> {networks.length} redes
          </span>
        </div>
        {networks.length === 0 ? (
          <div className="empty-state empty-state--small">
            <Antenna size={26} />
            <strong>No se detectaron redes cercanas</strong>
            <span>Puede requerir permiso de ubicación de Windows o un nuevo escaneo.</span>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="device-table wifi-table">
              <thead>
                <tr>
                  <th>Red</th>
                  <th>BSSID</th>
                  <th>Señal</th>
                  <th>Banda</th>
                  <th>Canal</th>
                  <th>Radio</th>
                  <th>Seguridad</th>
                </tr>
              </thead>
              <tbody>
                {networks.map((item) => (
                  <tr key={`${item.ssid}-${item.bssid}`} className={item.ssid === wifi.ssid ? "current-ap" : ""}>
                    <td>
                      <div className="wifi-name">
                        <Wifi size={16} />
                        <div>
                          <strong>{item.ssid}</strong>
                          {item.ssid === wifi.ssid && <em>Conectada</em>}
                        </div>
                      </div>
                    </td>
                    <td className="mono-cell">
                      <strong>{item.bssid ?? "—"}</strong>
                    </td>
                    <td>
                      <div className="signal-inline">
                        <div className="signal-bars">
                          {[1, 2, 3, 4].map((bar) => (
                            <span
                              key={bar}
                              className={(item.signal_percent ?? 0) >= bar * 25 ? "is-on" : ""}
                            />
                          ))}
                        </div>
                        <strong>{item.signal_percent ?? 0}%</strong>
                      </div>
                    </td>
                    <td>{item.band ?? "—"}</td>
                    <td>{item.channel ?? "—"}</td>
                    <td>{item.radio_type ?? "—"}</td>
                    <td>
                      <div className="wifi-security">
                        <LockKeyhole size={13} />
                        <span>{item.authentication ?? "—"}</span>
                        {item.encryption && <em>{item.encryption}</em>}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </article>
    </div>
  );
}
