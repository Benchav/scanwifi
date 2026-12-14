import { CheckCircle2, Download, Gauge, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api";
import type { SpeedTestEngineStatus } from "../types";

interface SpeedEnginePanelProps {
  busyAction: string | null;
  onInstall: (acceptLicense: boolean) => Promise<unknown>;
}

export function SpeedEnginePanel({ busyAction, onInstall }: SpeedEnginePanelProps) {
  const [engine, setEngine] = useState<SpeedTestEngineStatus | null>(null);
  const [license, setLicense] = useState(false);
  const [loading, setLoading] = useState(true);

  const refresh = async () => {
    try {
      setEngine(await api.speedTestEngine());
    } catch {
      setEngine(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const install = async () => {
    const result = await onInstall(license);
    if (result) await refresh();
  };

  return (
    <article className="panel">
      <div className="panel__header">
        <div>
          <span className="panel__eyebrow">Precisión de medición</span>
          <h3>Motor Speedtest</h3>
        </div>
        <Gauge size={18} />
      </div>

      <div className="router-summary">
        <div>
          <span>Motor activo</span>
          <strong>{engine?.engine === "ookla-cli" ? "Ookla CLI oficial" : "Nativo Speedtest"}</strong>
        </div>
        <div>
          <span>Versión CLI</span>
          <strong>{engine?.version ?? "No instalado"}</strong>
        </div>
        <div>
          <span>Detección</span>
          <strong>{engine?.ookla_detected ? "Oficial verificada" : "Fallback nativo"}</strong>
        </div>
      </div>

      <p className="panel-copy">
        El CLI oficial de Ookla mide latencia, jitter, bajada, subida y pérdida de paquetes con el
        protocolo real de Speedtest. Si no está instalado, el panel usa el motor nativo y lo
        identifica claramente en cada resultado.
      </p>

      {engine?.ookla_detected ? (
        <div className="settings-note">
          <CheckCircle2 size={15} />
          <span>
            CLI oficial detectado en <span className="mono">{engine.path}</span>. Los próximos
            tests usarán este motor.
          </span>
        </div>
      ) : (
        <>
          <label className="license-check">
            <input
              type="checkbox"
              checked={license}
              onChange={(event) => setLicense(event.target.checked)}
            />
            <span>
              Acepto la licencia de Ookla y autorizo la descarga del CLI oficial para Windows x64.
              El binario se descarga desde <span className="mono">install.speedtest.net</span> y
              queda en <span className="mono">data/tools/</span>.
            </span>
          </label>
          <button
            type="button"
            className="btn btn--violet"
            onClick={() => void install()}
            disabled={!license || busyAction !== null || loading}
          >
            <Download size={16} /> {busyAction === "ookla" ? "Instalando..." : "Instalar CLI oficial"}
          </button>
        </>
      )}
      <div className="panel__footnote">
        <ShieldCheck size={13} /> El motor nativo sigue disponible como respaldo si Ookla no está
        instalado o no hay Internet.
      </div>
    </article>
  );
}
