import {
  Activity,
  ArrowDownToLine,
  ShieldAlert,
  Smartphone,
  Wifi,
} from "lucide-react";
import type { ScanReport, SpeedTestResult, TrafficSample, WifiStatus } from "../types";
import { formatKbps, formatMbps } from "../utils";

interface KpiCardsProps {
  report: ScanReport | null;
  speed: SpeedTestResult | null;
  wifi: WifiStatus | null;
  traffic: TrafficSample | null;
}

export function KpiCards({ report, speed, wifi, traffic }: KpiCardsProps) {
  const newDevices = report?.devices.filter((device) => device.is_new).length ?? 0;
  const alerts =
    (report?.intruder_count ?? 0) + (report?.suspicious_count ?? 0);
  const authorized = report?.authorized_count ?? 0;

  return (
    <section className="kpi-grid">
      <article className="kpi-card">
        <div className="kpi-card__icon kpi-card__icon--cyan">
          <Smartphone size={20} />
        </div>
        <div className="kpi-card__body">
          <span className="kpi-card__label">Dispositivos</span>
          <strong>{report?.total_devices ?? 0}</strong>
          <span className="kpi-card__hint">
            {report ? `${newDevices} nuevos · ${authorized} autorizados` : "Sin escaneos todavía"}
          </span>
        </div>
        <div className="kpi-card__spark kpi-card__spark--cyan">
          {[22, 38, 31, 52, 44, 68, 60].map((height, index) => (
            <span key={index} style={{ height: `${height}%` }} />
          ))}
        </div>
      </article>

      <article className={`kpi-card ${alerts > 0 ? "kpi-card--alert" : ""}`}>
        <div className={`kpi-card__icon ${alerts > 0 ? "kpi-card__icon--red" : "kpi-card__icon--green"}`}>
          <ShieldAlert size={20} />
        </div>
        <div className="kpi-card__body">
          <span className="kpi-card__label">Alertas de seguridad</span>
          <strong>{alerts}</strong>
          <span className="kpi-card__hint">
            {report
              ? `${report.intruder_count} intrusos · ${report.suspicious_count} sospechosos · ${report.unrecognized_count ?? 0} no reconocidos`
              : "Sin datos"}
          </span>
        </div>
        <div className={`kpi-card__pulse ${alerts > 0 ? "kpi-card__pulse--red" : ""}`}>
          <span />
        </div>
      </article>

      <article className="kpi-card">
        <div className="kpi-card__icon kpi-card__icon--violet">
          <ArrowDownToLine size={20} />
        </div>
        <div className="kpi-card__body">
          <span className="kpi-card__label">Velocidad de bajada</span>
          <strong>
            {formatMbps(speed?.download_mbps)} <small>Mbps</small>
          </strong>
          <span className="kpi-card__hint">
            {speed
              ? `Subida ${formatMbps(speed.upload_mbps)} Mbps · Ping ${Math.round(speed.ping_ms)} ms`
              : "Pulsa Test de velocidad"}
          </span>
        </div>
        <div className="kpi-card__gauge" aria-hidden="true">
          <span style={{ width: `${Math.min(100, (speed?.download_mbps ?? 0) / 2)}%` }} />
        </div>
      </article>

      <article className="kpi-card">
        <div className="kpi-card__icon kpi-card__icon--amber">
          <Wifi size={20} />
        </div>
        <div className="kpi-card__body">
          <span className="kpi-card__label">Señal Wi-Fi</span>
          <strong>
            {wifi?.signal_percent ?? 0} <small>%</small>
          </strong>
          <span className="kpi-card__hint">
            {wifi?.connected
              ? `${wifi.band ?? "Wi-Fi"} · Canal ${wifi.channel ?? "—"} · ${wifi.radio_type ?? "—"}`
              : "Sin conexión inalámbrica"}
          </span>
        </div>
        <div className="kpi-card__traffic">
          <span>
            <Activity size={13} /> {traffic ? formatKbps(traffic.rx_kbps) : "—"}
          </span>
          <span className="kpi-card__traffic-up">
            ↑ {traffic ? formatKbps(traffic.tx_kbps) : "—"}
          </span>
        </div>
      </article>
    </section>
  );
}
