import { ArrowDown, ArrowUp, Activity } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { TrafficSample } from "../types";
import { formatKbps } from "../utils";

interface TrafficCardProps {
  traffic: TrafficSample | null;
}

interface Point {
  rx: number;
  tx: number;
}

export function TrafficCard({ traffic }: TrafficCardProps) {
  const [history, setHistory] = useState<Point[]>([]);

  useEffect(() => {
    if (!traffic) return;
    setHistory((current) => [...current.slice(-29), { rx: traffic.rx_kbps, tx: traffic.tx_kbps }]);
  }, [traffic]);

  const max = useMemo(
    () => Math.max(100, ...history.flatMap((item) => [item.rx, item.tx])),
    [history],
  );

  const buildPoints = (key: "rx" | "tx") =>
    history
      .map((item, index) => {
        const x = history.length <= 1 ? 0 : (index / (history.length - 1)) * 100;
        const y = 34 - Math.min(30, (item[key] / max) * 30);
        return `${x},${y}`;
      })
      .join(" ");

  const total = (traffic?.rx_kbps ?? 0) + (traffic?.tx_kbps ?? 0);
  return (
    <article className="panel traffic-card">
      <div className="panel__header">
        <div>
          <span className="panel__eyebrow">Tráfico en vivo</span>
          <h3>Actividad de la interfaz</h3>
        </div>
        <span className="badge badge--live">
          <span className="live-dot" /> En vivo
        </span>
      </div>

      <div className="traffic-card__values">
        <div>
          <span className="traffic-card__label">
            <ArrowDown size={14} /> Bajada
          </span>
          <strong>{formatKbps(traffic?.rx_kbps ?? 0)}</strong>
        </div>
        <div>
          <span className="traffic-card__label">
            <ArrowUp size={14} /> Subida
          </span>
          <strong>{formatKbps(traffic?.tx_kbps ?? 0)}</strong>
        </div>
      </div>

      <div className="traffic-chart" aria-hidden="true">
        {history.length > 1 ? (
          <svg viewBox="0 0 100 36" preserveAspectRatio="none">
            <defs>
              <linearGradient id="trafficFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#2de2a6" stopOpacity="0.35" />
                <stop offset="100%" stopColor="#2de2a6" stopOpacity="0" />
              </linearGradient>
            </defs>
            <polygon
              points={`0,36 ${buildPoints("rx")} 100,36`}
              fill="url(#trafficFill)"
              stroke="none"
            />
            <polyline points={buildPoints("rx")} fill="none" stroke="#2de2a6" strokeWidth="1.2" />
            <polyline
              points={buildPoints("tx")}
              fill="none"
              stroke="#6ea8fe"
              strokeWidth="1"
              strokeDasharray="2 2"
            />
          </svg>
        ) : (
          <div className="traffic-chart__empty">
            <Activity size={18} />
            <span>Recopilando muestras...</span>
          </div>
        )}
      </div>

      <div className="traffic-card__footer">
        <span>{traffic?.interface_name ?? "Interfaz activa"}</span>
        <span>{formatKbps(total)} total</span>
      </div>
    </article>
  );
}
