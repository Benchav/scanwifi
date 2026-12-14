import { Download, ShieldCheck, ShieldAlert, ShieldQuestion, UserCheck } from "lucide-react";
import { api } from "../api";
import type { ScanReport } from "../types";
import { DeviceTable } from "./DeviceTable";

interface DevicesViewProps {
  report: ScanReport | null;
  busyAction: string | null;
  onSelect: (identifier: string) => void;
  onCreateBaseline: () => void;
}

export function DevicesView({ report, busyAction, onSelect, onCreateBaseline }: DevicesViewProps) {
  const devices = report?.devices ?? [];
  const unverified = devices.filter((device) => device.trust_status === "SIN VALIDAR").length;
  const stats = [
    {
      label: "Autorizados",
      value: report?.authorized_count ?? 0,
      icon: UserCheck,
      tone: "green",
    },
    { label: "Sin validar", value: unverified, icon: ShieldQuestion, tone: "amber" },
    { label: "Sospechosos", value: report?.suspicious_count ?? 0, icon: ShieldAlert, tone: "orange" },
    { label: "Intrusos", value: report?.intruder_count ?? 0, icon: ShieldAlert, tone: "red" },
  ];

  return (
    <div className="view-stack">
      <div className="devices-summary">
        {stats.map((stat) => {
          const Icon = stat.icon;
          return (
            <div className={`mini-stat mini-stat--${stat.tone}`} key={stat.label}>
              <Icon size={18} />
              <div>
                <strong>{stat.value}</strong>
                <span>{stat.label}</span>
              </div>
            </div>
          );
        })}
        <div className="devices-summary__actions">
          <button
            type="button"
            className="btn btn--ghost"
            onClick={onCreateBaseline}
            disabled={!report || busyAction !== null}
          >
            <ShieldCheck size={16} />
            {busyAction === "baseline" ? "Creando..." : "Crear línea base"}
          </button>
          <div className="export-menu">
            <button type="button" className="btn btn--ghost" disabled={!report}>
              <Download size={16} /> Exportar
            </button>
            <div className="export-menu__pop">
              <a href={api.exportUrl("csv")} download>
                CSV
              </a>
              <a href={api.exportUrl("json")} download>
                JSON
              </a>
              <a href={api.exportUrl("md")} download>
                Markdown
              </a>
            </div>
          </div>
        </div>
      </div>

      <DeviceTable
        devices={devices}
        onSelect={(device) => onSelect(device.mac ?? device.ip)}
      />
    </div>
  );
}
