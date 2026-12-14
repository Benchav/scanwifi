import { ArrowDown, ArrowUp, CalendarClock, ExternalLink, History, Timer } from "lucide-react";
import type { ScanRunSummary, SpeedTestHistory } from "../types";
import { formatDateTime, formatDuration, formatMbps } from "../utils";

interface HistoryViewProps {
  scans: ScanRunSummary[];
  speedHistory: SpeedTestHistory;
  onOpenScan: (scanId: string) => void;
}

export function HistoryView({ scans, speedHistory, onOpenScan }: HistoryViewProps) {
  const tests = [...speedHistory.history].slice(0, 14).reverse();
  const maxSpeed = Math.max(10, ...tests.flatMap((item) => [item.download_mbps, item.upload_mbps]));

  return (
    <div className="view-stack">
      <div className="split-grid">
        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Auditoría</span>
              <h3>Escaneos guardados</h3>
            </div>
            <span className="badge badge--gateway">
              <History size={13} /> {scans.length} registros
            </span>
          </div>

          {scans.length === 0 ? (
            <div className="empty-state empty-state--small">
              <CalendarClock size={26} />
              <strong>Aún no hay escaneos</strong>
              <span>Ejecuta el primer escaneo desde el resumen.</span>
            </div>
          ) : (
            <div className="history-list">
              {scans.map((scan) => (
                <button
                  type="button"
                  className="history-row"
                  key={scan.scan_id}
                  onClick={() => onOpenScan(scan.scan_id)}
                >
                  <div className="history-row__date">
                    <strong>{formatDateTime(scan.completed_at)}</strong>
                    <span>
                      <Timer size={12} /> {formatDuration(scan.duration_seconds)} ·{" "}
                      {scan.subnet_cidr}
                    </span>
                  </div>
                  <div className="history-row__metrics">
                    <span>
                      <strong>{scan.total_devices}</strong> equipos
                    </span>
                    <span className="is-green">
                      <strong>{scan.authorized_count}</strong> autorizados
                    </span>
                    <span className={scan.unrecognized_count > 0 ? "is-violet" : ""}>
                      <strong>{scan.unrecognized_count ?? 0}</strong> no reconocidos
                    </span>
                    <span className={scan.intruder_count > 0 ? "is-red" : ""}>
                      <strong>{scan.intruder_count}</strong> intrusos
                    </span>
                  </div>
                  <ExternalLink size={16} />
                </button>
              ))}
            </div>
          )}
        </article>

        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Rendimiento</span>
              <h3>Historial de velocidad</h3>
            </div>
            <span className="badge badge--gateway">
              <ArrowDown size={13} /> {speedHistory.history.length} tests
            </span>
          </div>

          {tests.length === 0 ? (
            <div className="empty-state empty-state--small">
              <Timer size={26} />
              <strong>Sin mediciones</strong>
              <span>Ejecuta un test de velocidad desde el resumen.</span>
            </div>
          ) : (
            <>
              <div className="speed-history-chart">
                {tests.map((test) => (
                  <div className="speed-history-item" key={`${test.id}-${test.tested_at}`}>
                    <div className="speed-history-item__bars">
                      <span
                        className="speed-history-item__bar speed-history-item__bar--down"
                        style={{ height: `${Math.max(3, (test.download_mbps / maxSpeed) * 100)}%` }}
                        title={`${formatMbps(test.download_mbps)} Mbps bajada`}
                      />
                      <span
                        className="speed-history-item__bar speed-history-item__bar--up"
                        style={{ height: `${Math.max(3, (test.upload_mbps / maxSpeed) * 100)}%` }}
                        title={`${formatMbps(test.upload_mbps)} Mbps subida`}
                      />
                    </div>
                    <span>{new Date(test.tested_at).toLocaleDateString("es-NI", { day: "2-digit", month: "2-digit" })}</span>
                  </div>
                ))}
              </div>
              <div className="chart-legend">
                <span>
                  <ArrowDown size={13} /> Bajada
                </span>
                <span>
                  <ArrowUp size={13} /> Subida
                </span>
              </div>
              <div className="speed-history-table">
                {[...speedHistory.history].slice(0, 5).map((test) => (
                  <div key={`${test.id}-row`}>
                    <span>{formatDateTime(test.tested_at)}</span>
                    <strong>{formatMbps(test.download_mbps)} Mbps</strong>
                    <span>{formatMbps(test.upload_mbps)} Mbps</span>
                    <em>{test.isp ?? "—"}</em>
                  </div>
                ))}
              </div>
            </>
          )}
        </article>
      </div>
    </div>
  );
}
