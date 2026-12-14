import {
  Database,
  Download,
  FileJson,
  FileSpreadsheet,
  Globe2,
  Info,
  Laptop,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api";
import type { ScanReport } from "../types";
import { formatDateTime } from "../utils";

interface SettingsViewProps {
  report: ScanReport | null;
  busyAction: string | null;
  onUpdateOui: () => void;
  onCreateBaseline: () => void;
}

export function SettingsView({
  report,
  busyAction,
  onUpdateOui,
  onCreateBaseline,
}: SettingsViewProps) {
  const [system, setSystem] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    void api
      .system()
      .then(setSystem)
      .catch(() => setSystem(null));
  }, []);

  return (
    <div className="view-stack">
      <div className="split-grid">
        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Motor de escaneo</span>
              <h3>Capacidades activas</h3>
            </div>
            <span className="badge badge--authorized">
              <Sparkles size={13} /> Precisión avanzada
            </span>
          </div>
          <div className="capability-list">
            {[
              ["ARP nativo", "SendARP de alto paralelismo en Windows y tabla ARP del sistema."],
              ["ICMP + TCP", "Barrido completo de la subred para despertar y encontrar hosts."],
              ["mDNS / SSDP / WSD", "Apple, Google Cast, Roku, impresoras, cámaras y UPnP."],
              ["NetBIOS / LLMNR / SNMP", "Nombres de equipo, grupos de trabajo y firmware."],
              ["Puertos y banners", "HTTP, SSH, SMB, RDP, RTSP, AirPlay, Cast, impresión y NAS."],
              ["Evidencia ponderada", "Cada clasificación incluye la señal que la justifica."],
            ].map(([title, detail]) => (
              <div className="capability-row" key={title}>
                <span className="capability-row__check">
                  <ShieldCheck size={15} />
                </span>
                <div>
                  <strong>{title}</strong>
                  <p>{detail}</p>
                </div>
              </div>
            ))}
          </div>
        </article>

        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Sistema</span>
              <h3>Diagnóstico local</h3>
            </div>
            <span className="badge badge--gateway">
              <Laptop size={13} /> {String(system?.hostname ?? "—")}
            </span>
          </div>
          <div className="system-grid">
            <div>
              <span>Aplicación</span>
              <strong>{String(system?.app ?? "Scan WiFi JoshBen")}</strong>
            </div>
            <div>
              <span>Versión</span>
              <strong>{String(system?.version ?? "—")}</strong>
            </div>
            <div>
              <span>Python</span>
              <strong>{String(system?.python ?? "—")}</strong>
            </div>
            <div>
              <span>Plataforma</span>
              <strong>{String(system?.platform ?? "—")}</strong>
            </div>
            <div>
              <span>Base de datos</span>
              <strong className="mono">{String(system?.db_path ?? "—")}</strong>
            </div>
            <div>
              <span>Último escaneo</span>
              <strong>{report ? formatDateTime(report.completed_at) : "—"}</strong>
            </div>
          </div>
          <div className="settings-note">
            <Info size={15} />
            <span>
              El panel escucha únicamente en 127.0.0.1 por defecto. No tiene autenticación remota:
              no lo expongas a Internet.
            </span>
          </div>
        </article>
      </div>

      <div className="split-grid">
        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Inventario</span>
              <h3>Línea base de confianza</h3>
            </div>
            <Database size={18} />
          </div>
          <p className="panel-copy">
            Autoriza todos los dispositivos del último escaneo para que cualquier equipo nuevo sea
            marcado automáticamente como intruso.
          </p>
          <button
            type="button"
            className="btn btn--primary"
            onClick={onCreateBaseline}
            disabled={!report || busyAction !== null}
          >
            <ShieldCheck size={16} />
            {busyAction === "baseline" ? "Creando línea base..." : "Autorizar todos los equipos"}
          </button>
          <div className="panel__footnote">
            El equipo local se excluye. Los dispositivos bloqueados deben quitarse primero.
          </div>
        </article>

        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Catálogo</span>
              <h3>Fabricantes OUI</h3>
            </div>
            <Globe2 size={18} />
          </div>
          <p className="panel-copy">
            Descarga el catálogo IEEE/Wireshark más reciente para mejorar la identificación de
            fabricantes y modelos.
          </p>
          <button
            type="button"
            className="btn btn--ghost"
            onClick={onUpdateOui}
            disabled={busyAction !== null}
          >
            <RefreshCw size={16} className={busyAction === "oui" ? "spin" : ""} />
            {busyAction === "oui" ? "Actualizando..." : "Actualizar catálogo OUI"}
          </button>
          <div className="panel__footnote">
            El catálogo se guarda en <span className="mono">data/oui_cache.json</span>.
          </div>
        </article>
      </div>

      <article className="panel">
        <div className="panel__header">
          <div>
            <span className="panel__eyebrow">Exportación</span>
            <h3>Reportes auditables</h3>
          </div>
          <Download size={18} />
        </div>
        <p className="panel-copy">
          Descarga el último reporte con dispositivos, evidencia, estado de confianza y puertos
          abiertos.
        </p>
        <div className="export-row">
          <a className="btn btn--ghost" href={api.exportUrl("csv")} download>
            <FileSpreadsheet size={16} /> CSV para Excel
          </a>
          <a className="btn btn--ghost" href={api.exportUrl("json")} download>
            <FileJson size={16} /> JSON técnico
          </a>
          <a className="btn btn--ghost" href={api.exportUrl("md")} download>
            <Terminal size={16} /> Markdown
          </a>
        </div>
      </article>
    </div>
  );
}
