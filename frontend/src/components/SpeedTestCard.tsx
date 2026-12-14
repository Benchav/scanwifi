import { ArrowDown, ArrowUp, Gauge, Radio, Square, Timer, Wifi } from "lucide-react";
import type { CSSProperties } from "react";
import type { SpeedTestResult } from "../types";
import { formatDateTime, formatMbps } from "../utils";

interface SpeedTestCardProps {
  latest: SpeedTestResult | null;
  progress: { status: string; progress: number; message: string };
  disabled: boolean;
  onStart: () => void;
  onCancel: () => void;
  compact?: boolean;
}

export function SpeedTestCard({
  latest,
  progress,
  disabled,
  onStart,
  onCancel,
  compact = false,
}: SpeedTestCardProps) {
  const running = progress.status === "running" || progress.status === "queued";
  const download = latest?.download_mbps ?? 0;
  const dialValue = Math.min(100, Math.sqrt(download / 300) * 100);
  const style = { "--dial": `${(dialValue / 100) * 360}deg` } as CSSProperties;

  return (
    <article className={`panel speed-card ${compact ? "speed-card--compact" : ""}`}>
      <div className="panel__header">
        <div>
          <span className="panel__eyebrow">Speedtest.net</span>
          <h3>{compact ? "Velocidad de Internet" : "Test de rendimiento"}</h3>
        </div>
        <span className={`badge ${running ? "badge--live" : "badge--gateway"}`}>
          <Radio size={13} /> {running ? "Midiendo" : "Servicio activo"}
        </span>
      </div>

      <div className="speed-card__body">
        <div className="speed-dial" style={style}>
          <div className="speed-dial__inner">
            <span className="speed-dial__label">Bajada</span>
            <strong>{formatMbps(latest?.download_mbps)}</strong>
            <span className="speed-dial__unit">Mbps</span>
          </div>
        </div>

        <div className="speed-card__metrics">
          <div className="speed-metric">
            <span>
              <ArrowUp size={14} /> Subida
            </span>
            <strong>{formatMbps(latest?.upload_mbps)} Mbps</strong>
          </div>
          <div className="speed-metric">
            <span>
              <Timer size={14} /> Ping
            </span>
            <strong>{latest ? `${Math.round(latest.ping_ms)} ms` : "—"}</strong>
          </div>
          <div className="speed-metric">
            <span>
              <Gauge size={14} /> Jitter
            </span>
            <strong>{latest ? `${latest.jitter_ms.toFixed(0)} ms` : "—"}</strong>
          </div>
          <div className="speed-metric">
            <span>
              <Wifi size={14} /> Proveedor
            </span>
            <strong>{latest?.isp ?? "—"}</strong>
          </div>
        </div>
      </div>

      {running ? (
        <div className="speed-card__progress">
          <div className="scan-progress__head">
            <span>{progress.message || "Midiendo velocidad..."}</span>
            <strong>{progress.progress}%</strong>
          </div>
          <div className="progress-track progress-track--violet">
            <span style={{ width: `${Math.max(progress.progress, 2)}%` }} />
          </div>
          <button type="button" className="text-btn text-btn--danger" onClick={onCancel}>
            <Square size={13} /> Cancelar test
          </button>
        </div>
      ) : (
        <div className="speed-card__footer">
          <div className="speed-card__meta">
            <span>
              <ArrowDown size={13} /> Servidor: {latest?.server_name ?? "selección automática"}
            </span>
            <span>Motor: {latest?.engine ?? "nativo"}</span>
            <span>{latest ? formatDateTime(latest.tested_at) : "Sin mediciones"}</span>
          </div>
          <button type="button" className="btn btn--violet" onClick={onStart} disabled={disabled}>
            <Gauge size={16} /> {latest ? "Repetir test" : "Test de velocidad"}
          </button>
        </div>
      )}
    </article>
  );
}
