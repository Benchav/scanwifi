import { Radar, ScanLine, Square, Sparkles } from "lucide-react";
import type { ScanReport } from "../types";
import { formatDateTime, formatDuration } from "../utils";

export type ScanMode = "rapido" | "completo" | "profundo";

const MODES: Array<{ key: ScanMode; label: string; detail: string }> = [
  { key: "rapido", label: "Rápido", detail: "~10 s · descubrimiento esencial" },
  { key: "completo", label: "Completo", detail: "ARP + ICMP + puertos + huellas" },
  { key: "profundo", label: "Profundo", detail: "Máxima precisión y tiempo de espera" },
];

interface ScanHeroProps {
  report: ScanReport | null;
  mode: ScanMode;
  onModeChange: (mode: ScanMode) => void;
  progress: { status: string; progress: number; message: string };
  busy: boolean;
  onScan: () => void;
  onCancel: () => void;
}

export function ScanHero({
  report,
  mode,
  onModeChange,
  progress,
  busy,
  onScan,
  onCancel,
}: ScanHeroProps) {
  const running = progress.status === "running" || progress.status === "queued";
  const devices = report?.total_devices ?? 0;
  return (
    <section className={`scan-hero ${running ? "scan-hero--running" : ""}`}>
      <div className="scan-hero__glow" />
      <div className="scan-hero__content">
        <div className="pill pill--accent">
          <Sparkles size={14} />
          Motor de precisión multi-protocolo
        </div>
        <h2>Descubre cada dispositivo de tu red.</h2>
        <p>
          Barrido ARP/ICMP/TCP, fingerprinting mDNS, UPnP, NetBIOS, SNMP, puertos y evidencia
          clasificada. Un clic, un informe completo.
        </p>

        <div className="mode-picker" role="group" aria-label="Modo de escaneo">
          {MODES.map((item) => (
            <button
              key={item.key}
              type="button"
              className={`mode-picker__item ${mode === item.key ? "mode-picker__item--active" : ""}`}
              onClick={() => onModeChange(item.key)}
              disabled={running}
            >
              <strong>{item.label}</strong>
              <span>{item.detail}</span>
            </button>
          ))}
        </div>

        {running ? (
          <div className="scan-progress">
            <div className="scan-progress__head">
              <span>{progress.message || "Escaneando red..."}</span>
              <strong>{progress.progress}%</strong>
            </div>
            <div className="progress-track">
              <span style={{ width: `${Math.max(progress.progress, 2)}%` }} />
            </div>
            <button type="button" className="text-btn text-btn--danger" onClick={onCancel}>
              <Square size={13} /> Cancelar escaneo
            </button>
          </div>
        ) : (
          <div className="scan-hero__actions">
            <button type="button" className="btn btn--scan" onClick={onScan} disabled={busy}>
              <ScanLine size={21} />
              Escanear red ahora
            </button>
            <div className="scan-hero__meta">
              {report ? (
                <>
                  <span>Último: {formatDateTime(report.completed_at)}</span>
                  <span>Duración: {formatDuration(report.duration_seconds)}</span>
                </>
              ) : (
                <span>Listo para el primer escaneo</span>
              )}
            </div>
          </div>
        )}
      </div>

      <div className="scan-visual" aria-hidden="true">
        <div className="radar">
          <span className="radar__ring radar__ring--1" />
          <span className="radar__ring radar__ring--2" />
          <span className="radar__ring radar__ring--3" />
          <span className="radar__cross radar__cross--h" />
          <span className="radar__cross radar__cross--v" />
          <span className="radar__sweep" />
          <span className="radar__blip radar__blip--1" />
          <span className="radar__blip radar__blip--2" />
          <span className="radar__blip radar__blip--3" />
          <span className="radar__blip radar__blip--4" />
          <span className="radar__blip radar__blip--5" />
          <div className="radar__center">
            <Radar size={22} />
            <strong>{devices}</strong>
            <span>equipos</span>
          </div>
        </div>
      </div>
    </section>
  );
}
