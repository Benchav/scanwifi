import {
  Activity,
  AlertTriangle,
  Check,
  Gauge,
  History,
  Info,
  MonitorPlay,
  Play,
  Server,
  Square,
  Timer,
  Wifi,
} from "lucide-react";
import { useEffect, useState } from "react";
import type { CSSProperties } from "react";
import type { VideoQualityResult, VideoQualityTier, VideoTierStatus } from "../types";
import { confidenceClass, formatDateTime, formatMbps } from "../utils";

interface VideoQualityViewProps {
  latest: VideoQualityResult | null;
  history: VideoQualityResult[];
  progress: { status: string; progress: number; message: string };
  disabled: boolean;
  onStart: () => void;
  onCancel: () => void;
}

const PROBE_TIERS = [
  { key: "360p", label: "360p", sub: "SD" },
  { key: "480p", label: "480p", sub: "SD" },
  { key: "720p", label: "720p", sub: "HD" },
  { key: "1080p", label: "1080p", sub: "Full HD" },
  { key: "1440p", label: "2K", sub: "QHD" },
  { key: "2160p", label: "4K", sub: "UHD" },
];

const FALLBACK_TIERS: Array<Omit<VideoQualityTier, "status" | "headroom_mbps" | "detail">> = [
  {
    quality_key: "360p",
    label: "SD 360p",
    resolution: "360p",
    reference_bitrate_mbps: 1.5,
    required_mbps: 2,
  },
  {
    quality_key: "480p",
    label: "SD 480p",
    resolution: "480p",
    reference_bitrate_mbps: 2.5,
    required_mbps: 3.5,
  },
  {
    quality_key: "720p",
    label: "HD 720p",
    resolution: "720p",
    reference_bitrate_mbps: 5,
    required_mbps: 6.5,
  },
  {
    quality_key: "1080p",
    label: "Full HD 1080p",
    resolution: "1080p",
    reference_bitrate_mbps: 8,
    required_mbps: 10.5,
  },
  {
    quality_key: "1080p_high",
    label: "Full HD alta tasa",
    resolution: "1080p",
    reference_bitrate_mbps: 12,
    required_mbps: 15.5,
  },
  {
    quality_key: "1440p",
    label: "QHD 1440p",
    resolution: "1440p",
    reference_bitrate_mbps: 16,
    required_mbps: 21,
  },
  {
    quality_key: "2160p",
    label: "4K UHD",
    resolution: "2160p",
    reference_bitrate_mbps: 25,
    required_mbps: 32.5,
  },
  {
    quality_key: "2160p_hdr",
    label: "4K HDR / alta tasa",
    resolution: "2160p HDR",
    reference_bitrate_mbps: 50,
    required_mbps: 65,
  },
  {
    quality_key: "2160p_premium",
    label: "4K HDR premium",
    resolution: "2160p",
    reference_bitrate_mbps: 80,
    required_mbps: 104,
  },
];

function tierStatusLabel(status: VideoTierStatus | "unmeasured"): string {
  const labels: Record<VideoTierStatus | "unmeasured", string> = {
    supported_with_margin: "Soportado con margen",
    supported: "Soportado",
    borderline: "Al límite",
    unsupported: "No soportado",
    unmeasured: "Sin medir",
  };
  return labels[status];
}

function metricOrDash(value: number | null | undefined, suffix: string): string {
  if (value === null || value === undefined) return "—";
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${suffix}`;
}

export function VideoQualityView({
  latest,
  history,
  progress,
  disabled,
  onStart,
  onCancel,
}: VideoQualityViewProps) {
  const running = progress.status === "running" || progress.status === "queued";
  const [probeIndex, setProbeIndex] = useState(0);

  useEffect(() => {
    if (!running) {
      setProbeIndex(0);
      return;
    }
    setProbeIndex(0);
    const timer = window.setInterval(() => {
      setProbeIndex((current) => (current + 1) % PROBE_TIERS.length);
    }, 520);
    return () => window.clearInterval(timer);
  }, [running]);

  const liveMatch = progress.message.match(/([0-9]+(?:[.,][0-9]+)?)\s*Mbps/i);
  const liveMbps = liveMatch ? Number(liveMatch[1].replace(",", ".")) : null;
  const messageLower = progress.message.toLowerCase();
  const livePhase = messageLower.includes("subida")
    ? "Subida"
    : messageLower.includes("descarga")
      ? "Descarga"
      : messageLower.includes("latencia")
        ? "Latencia"
        : progress.progress < 12
          ? "Preparando"
          : progress.progress < 25
            ? "Latencia"
            : progress.progress < 92
              ? "Midiendo"
              : "Analizando";
  const gaugeValue =
    liveMbps !== null
      ? Math.min(100, Math.max(4, (liveMbps / 350) * 100))
      : Math.max(4, progress.progress);
  const gaugeStyle = { "--gauge-angle": `${gaugeValue * 3.6}deg` } as CSSProperties;
  const activeProbe = PROBE_TIERS[probeIndex] ?? PROBE_TIERS[0];
  const scannerLeft = `${((probeIndex + 0.5) / PROBE_TIERS.length) * 100}%`;

  const tiers: Array<
    Pick<
      VideoQualityTier,
      "quality_key" | "label" | "resolution" | "reference_bitrate_mbps" | "required_mbps"
    > & {
      status: VideoTierStatus | "unmeasured";
      detail?: string;
    }
  > = latest
    ? latest.tiers
    : FALLBACK_TIERS.map((tier) => ({ ...tier, status: "unmeasured" as const }));
  const recent = [...history].slice(0, 10).reverse();
  const maxHistorySpeed = Math.max(
    1,
    ...recent.map((item) => item.sustained_download_mbps),
  );

  return (
    <div className="view-stack video-view">
      <div className="view-toolbar">
        <div>
          <span className="panel__eyebrow">Streaming y videollamadas</span>
          <h2>Calidad de video</h2>
          <p>
            Mide velocidad sostenida, estabilidad, latencia bajo carga y estado Wi-Fi para estimar
            hasta qué calidad de video puede soportar la red conectada.
          </p>
        </div>
        <span className={`badge ${running ? "badge--live" : "badge--violet"}`}>
          <MonitorPlay size={13} /> {running ? "Midiendo" : "Prueba real"}
        </span>
      </div>

      <article className="panel video-test-card">
        <div className="panel__header">
          <div>
            <span className="panel__eyebrow">Prueba de capacidad de video</span>
            <h3>Rendimiento sostenido y calidad recomendada</h3>
          </div>
          <Activity size={18} />
        </div>

        {running ? (
          <div className="video-progress video-progress--live">
            <div className="video-live-stage">
              <div className="video-live-gauge" aria-hidden="true">
                <span className="video-live-gauge__pulse" />
                <div className="video-live-gauge__ring" style={gaugeStyle}>
                  <div className="video-live-gauge__inner">
                    <span>{livePhase}</span>
                    <strong>{liveMbps !== null ? liveMbps.toFixed(1) : "--"}</strong>
                    <em>Mbps en vivo</em>
                  </div>
                </div>
              </div>

              <div className="video-live-probe">
                <div className="video-live-probe__head">
                  <div>
                    <span className="panel__eyebrow">Sondeo visual de calidad</span>
                    <strong>
                      Probando {activeProbe?.label ?? "360p"} · {activeProbe?.sub ?? "SD"}
                    </strong>
                  </div>
                  <span className="video-live-probe__badge">
                    <span className="video-live-probe__dot" /> EN VIVO
                  </span>
                </div>
                <div className="video-probe__track">
                  <span className="video-probe__scanner" style={{ left: scannerLeft }} />
                  {PROBE_TIERS.map((tier, index) => (
                    <div
                      key={tier.key}
                      className={`video-probe__tier ${
                        index === probeIndex ? "is-active" : ""
                      } ${index < probeIndex ? "is-past" : ""}`}
                    >
                      <div className="video-probe__screen">
                        <span className="video-probe__scanline" />
                        <em>{tier.label}</em>
                      </div>
                      <strong>{tier.label}</strong>
                      <span>{tier.sub}</span>
                    </div>
                  ))}
                </div>
                <div className="scan-progress__head video-live-probe__message">
                  <span>{progress.message || "Midiendo capacidad de video..."}</span>
                  <strong>{progress.progress}%</strong>
                </div>
                <div className="progress-track progress-track--violet">
                  <span style={{ width: `${Math.max(progress.progress, 2)}%` }} />
                </div>
                <p className="video-live-probe__note">
                  Secuencia visual de referencia mientras se mide la red; el resultado real se
                  calcula al finalizar.
                </p>
              </div>
            </div>
            <div className="video-progress__meta">
              <span>Duración aproximada: 13–15 segundos · consume datos reales</span>
              <button type="button" className="text-btn text-btn--danger" onClick={onCancel}>
                <Square size={13} /> Cancelar prueba
              </button>
            </div>
          </div>
        ) : (
          <div className="video-test-card__body">
            <div className="video-test-card__copy">
              <p className="panel-copy">
                Descarga sostenida durante 8 segundos con 4 flujos, latencia bajo carga, subida
                durante 4 segundos y diagnóstico de la Wi-Fi. La prueba consume datos reales; en
                conexiones rápidas puede transferir cientos de MB.
              </p>
              <div className="video-test-card__actions">
                <button
                  type="button"
                  className="btn btn--violet"
                  onClick={onStart}
                  disabled={disabled}
                >
                  <Play size={16} /> {latest ? "Repetir prueba de video" : "Iniciar prueba de video"}
                </button>
                <span className="video-test-card__hint">
                  <Wifi size={14} /> Usa la red Wi-Fi conectada actualmente
                </span>
              </div>
            </div>

            {latest ? (
              <div
                className="video-result-hero video-result-hero--animated"
                key={latest.id ?? latest.tested_at}
              >
                <div className="video-result-hero__quality">
                  <span>Calidad máxima recomendada</span>
                  <strong>{latest.max_quality}</strong>
                  <em>Medida el {formatDateTime(latest.tested_at)}</em>
                </div>
                <div className="video-result-hero__scores">
                  <div>
                    <span>Estabilidad</span>
                    <strong>{latest.stability_score}/100</strong>
                    <div className="confidence-bar">
                      <span style={{ width: `${latest.stability_score}%` }} />
                    </div>
                  </div>
                  <div>
                    <span>Confianza</span>
                    <strong className={confidenceClass(latest.confidence)}>
                      {latest.confidence}
                    </strong>
                  </div>
                  <div>
                    <span>Videollamada / en vivo</span>
                    <strong>{latest.video_call_quality}</strong>
                  </div>
                </div>
              </div>
            ) : (
              <div className="video-result-hero video-result-hero--empty">
                <div className="video-result-hero__quality">
                  <span>Sin mediciones todavía</span>
                  <strong>—</strong>
                  <em>Inicia la primera prueba para estimar la calidad soportada.</em>
                </div>
              </div>
            )}
          </div>
        )}

        {latest && (
          <div className="video-metrics-grid">
            <div>
              <span>Bajada sostenida</span>
              <strong>{formatMbps(latest.sustained_download_mbps)} Mbps</strong>
              <em>Media estable tras el arranque</em>
            </div>
            <div>
              <span>Peor ventana (1 s)</span>
              <strong>{formatMbps(latest.p10_download_mbps)} Mbps</strong>
              <em>Clave para evitar buffering</em>
            </div>
            <div>
              <span>Pico de bajada</span>
              <strong>{formatMbps(latest.peak_download_mbps)} Mbps</strong>
              <em>Máximo observado</em>
            </div>
            <div>
              <span>Subida sostenida</span>
              <strong>
                {latest.sustained_upload_mbps !== null
                  ? `${formatMbps(latest.sustained_upload_mbps)} Mbps`
                  : "No medida"}
              </strong>
              <em>Videollamadas y directos</em>
            </div>
            <div>
              <span>Latencia en reposo</span>
              <strong>{metricOrDash(latest.latency_idle_ms, "ms")}</strong>
              <em>P95: {metricOrDash(latest.latency_p95_ms, "ms")}</em>
            </div>
            <div>
              <span>Latencia bajo carga</span>
              <strong>{metricOrDash(latest.loaded_latency_ms, "ms")}</strong>
              <em>
                {latest.latency_increase_ms !== null
                  ? `+${latest.latency_increase_ms.toFixed(0)} ms vs. reposo`
                  : "No medida"}
              </em>
            </div>
            <div>
              <span>Jitter</span>
              <strong>{metricOrDash(latest.jitter_ms, "ms")}</strong>
              <em>Variación de latencia</em>
            </div>
            <div>
              <span>Datos usados</span>
              <strong>{latest.data_used_mb.toFixed(1)} MB</strong>
              <em>Duración: {latest.duration_seconds.toFixed(1)} s</em>
            </div>
          </div>
        )}

        {latest && (
          <div className="speed-card__meta video-test-card__meta">
            <span>
              <Server size={13} /> Servidor: {latest.server_name ?? "selección automática"}
            </span>
            <span>ISP: {latest.isp ?? "no detectado"}</span>
            <span>Motor: {latest.engine}</span>
          </div>
        )}
      </article>

      <div className="split-grid">
        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Referencia conservadora</span>
              <h3>Escalera de calidad de video</h3>
            </div>
            <Gauge size={18} />
          </div>
          <div className="tier-list">
            {tiers.map((tier, index) => (
              <div
                className={`tier-item tier-item--${tier.status}`}
                key={`${latest?.id ?? "fallback"}-${tier.quality_key}`}
                style={{ animationDelay: `${Math.min(index * 45, 360)}ms` }}
              >
                <div className="tier-item__main">
                  <div className="tier-item__name">
                    <strong>{tier.label}</strong>
                    <span>
                      {tier.resolution} · referencia {tier.reference_bitrate_mbps} Mbps
                    </span>
                  </div>
                  <div className="tier-item__required">
                    <span>Requisito</span>
                    <strong>{tier.required_mbps} Mbps</strong>
                  </div>
                  <span className={`tier-status tier-status--${tier.status}`}>
                    {tierStatusLabel(tier.status)}
                  </span>
                </div>
                {tier.detail && <p className="tier-item__detail">{tier.detail}</p>}
              </div>
            ))}
          </div>
          <div className="panel__footnote">
            Requisitos con margen del 30 % sobre el bitrate de referencia. Códecs H.265/AV1 pueden
            necesitar menos bitrate que H.264/VP9.
          </div>
        </article>

        <div className="view-stack">
          <article className="panel">
            <div className="panel__header">
              <div>
                <span className="panel__eyebrow">Diagnóstico inalámbrico</span>
                <h3>Estado de la Wi-Fi durante la prueba</h3>
              </div>
              <Wifi size={18} />
            </div>
            {latest && latest.wifi_ssid ? (
              <div className="video-wifi-grid">
                <div>
                  <span>Red</span>
                  <strong>{latest.wifi_ssid}</strong>
                </div>
                <div>
                  <span>Banda</span>
                  <strong>{latest.wifi_band ?? "—"}</strong>
                </div>
                <div>
                  <span>Canal</span>
                  <strong>{latest.wifi_channel ?? "—"}</strong>
                </div>
                <div>
                  <span>Señal</span>
                  <strong>
                    {latest.wifi_signal_percent !== null
                      ? `${latest.wifi_signal_percent}%`
                      : "—"}
                  </strong>
                </div>
                <div>
                  <span>RSSI</span>
                  <strong>
                    {latest.wifi_rssi !== null ? `${latest.wifi_rssi} dBm` : "—"}
                  </strong>
                </div>
                <div>
                  <span>Enlace</span>
                  <strong>{formatMbps(latest.wifi_link_rx_mbps)} Mbps</strong>
                </div>
              </div>
            ) : (
              <p className="muted-text">
                {latest
                  ? "La última prueba no reportó una conexión Wi-Fi activa."
                  : "Ejecuta una prueba para registrar la señal, banda y canal Wi-Fi."}
              </p>
            )}
          </article>

          <article className="panel">
            <div className="panel__header">
              <div>
                <span className="panel__eyebrow">Interpretación</span>
                <h3>Alertas y recomendaciones</h3>
              </div>
              <Info size={18} />
            </div>
            {latest && (latest.warnings.length > 0 || latest.recommendations.length > 0) ? (
              <div className="video-advice">
                {latest.warnings.map((warning) => (
                  <div className="video-advice__item video-advice__item--warning" key={warning}>
                    <AlertTriangle size={15} />
                    <span>{warning}</span>
                  </div>
                ))}
                {latest.recommendations.map((recommendation) => (
                  <div className="video-advice__item video-advice__item--ok" key={recommendation}>
                    <Check size={15} />
                    <span>{recommendation}</span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="muted-text">
                La prueba mostrará aquí advertencias de señal, interferencia, jitter o latencia bajo
                carga, junto con recomendaciones concretas.
              </p>
            )}
          </article>
        </div>
      </div>

      <article className="panel">
        <div className="panel__header">
          <div>
            <span className="panel__eyebrow">Evolución</span>
            <h3>Historial de pruebas de video</h3>
          </div>
          <span className="badge badge--gateway">
            <History size={13} /> {history.length} pruebas
          </span>
        </div>
        {recent.length === 0 ? (
          <div className="empty-state empty-state--small">
            <MonitorPlay size={26} />
            <strong>Sin pruebas de video todavía</strong>
            <span>Inicia la primera prueba para guardar la calidad soportada.</span>
          </div>
        ) : (
          <div className="video-history">
            <div className="video-history__chart">
              {recent.map((item) => (
                <div
                  className="video-history__bar-wrap"
                  key={`${item.id}-${item.tested_at}`}
                  title={`${formatDateTime(item.tested_at)} · ${item.max_quality}`}
                >
                  <div className="video-history__bar-track">
                    <span
                      style={{
                        height: `${Math.max(5, (item.sustained_download_mbps / maxHistorySpeed) * 100)}%`,
                      }}
                    />
                  </div>
                  <span>{new Date(item.tested_at).toLocaleDateString("es-NI", { day: "2-digit", month: "2-digit" })}</span>
                </div>
              ))}
            </div>
            <div className="video-history__list">
              {[...history].slice(0, 8).map((item) => (
                <div key={`${item.id}-row`} className="video-history__row">
                  <div>
                    <strong>{item.max_quality}</strong>
                    <span>{formatDateTime(item.tested_at)}</span>
                  </div>
                  <span>
                    <strong>{formatMbps(item.sustained_download_mbps)} Mbps</strong>
                    <em>sostenida · peor {formatMbps(item.p10_download_mbps)} Mbps</em>
                  </span>
                  <span>
                    <strong>{item.stability_score}/100</strong>
                    <em>estabilidad</em>
                  </span>
                  <span>
                    <strong>{item.video_call_quality}</strong>
                    <em>videollamada</em>
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </article>

      <article className="panel video-disclaimer">
        <div className="panel__header">
          <div>
            <span className="panel__eyebrow">Transparencia</span>
            <h3>Qué mide y qué no mide esta prueba</h3>
          </div>
          <Timer size={18} />
        </div>
        <p className="panel-copy">
          La prueba usa tráfico HTTP real contra un servidor Speedtest cercano. La calidad máxima
          es una estimación técnica basada en velocidad sostenida, peor ventana, latencia, jitter y
          estado Wi-Fi; no es una certificación de Netflix, YouTube ni otro servicio. La calidad
          real también depende del CDN, DRM, códec, plan contratado, dispositivo y congestión
          externa. La pérdida de paquetes no se reporta si no se mide con una fuente real.
        </p>
      </article>
    </div>
  );
}
