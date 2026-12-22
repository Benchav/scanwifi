import {
  Copy,
  Database,
  Download,
  FileJson,
  FileSpreadsheet,
  Globe2,
  Info,
  KeyRound,
  Laptop,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Terminal,
  WifiOff,
} from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api";
import type { RouterClient, RouterStatus, ScanReport } from "../types";
import { formatDateTime } from "../utils";
import { RouterPanel } from "./RouterPanel";
import { SpeedEnginePanel } from "./SpeedEnginePanel";

interface SettingsViewProps {
  report: ScanReport | null;
  routerStatus: RouterStatus | null;
  busyAction: string | null;
  onUpdateOui: () => void;
  onCreateBaseline: () => void;
  onRefreshRouter: (force?: boolean) => Promise<RouterStatus | null>;
  onConfigureRouter: (
    username: string,
    password: string,
    provider?: string,
    baseUrl?: string,
  ) => Promise<RouterStatus | null>;
  onLogoutRouter: () => Promise<RouterStatus | null>;
  onImportRouterClients: (clients: RouterClient[]) => Promise<RouterStatus | null>;
  onInstallOokla: (acceptLicense: boolean) => Promise<unknown>;
}

export function SettingsView({
  report,
  routerStatus,
  busyAction,
  onUpdateOui,
  onCreateBaseline,
  onRefreshRouter,
  onConfigureRouter,
  onLogoutRouter,
  onImportRouterClients,
  onInstallOokla,
}: SettingsViewProps) {
  const [system, setSystem] = useState<Record<string, unknown> | null>(null);
  const [strongPassword, setStrongPassword] = useState("");

  const generatePassword = () => {
    const symbols = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%*-_+";
    const bytes = new Uint8Array(24);
    crypto.getRandomValues(bytes);
    setStrongPassword(Array.from(bytes, (byte) => symbols[byte % symbols.length]).join(""));
  };

  const copyPassword = async () => {
    if (strongPassword) await navigator.clipboard.writeText(strongPassword);
  };

  useEffect(() => {
    void api
      .system()
      .then(setSystem)
      .catch(() => setSystem(null));
  }, []);

  useEffect(() => {
    if (!routerStatus) {
      void onRefreshRouter();
    }
  }, [onRefreshRouter, routerStatus]);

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
              [
                "Diagnóstico de nombres",
                "Muestra qué protocolo respondió, qué nombre expuso y cuáles no respondieron.",
              ],
              [
                "Identidades multi-MAC",
                "Vincula una MAC privada rotada con su equipo conocido y conserva su nombre.",
              ],
              [
                "Contraseña Wi-Fi y QR",
                "Muestra la clave bajo demanda y genera un QR local para conectar teléfonos.",
              ],
              [
                "Bloqueo real en router",
                "Control de acceso Wi-Fi o pausa de Internet con bloqueo y desbloqueo verificados.",
              ],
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
            <div>
              <span>Nmap</span>
              <strong>{system?.nmap_available ? "Instalado" : "No instalado"}</strong>
            </div>
            <div>
              <span>Npcap / Scapy</span>
              <strong>
                {system?.npcap_available
                  ? "Npcap activo"
                  : system?.scapy_available
                    ? "Scapy sin Npcap"
                    : "No instalado"}
              </strong>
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
        <RouterPanel
          status={routerStatus}
          busyAction={busyAction}
          onRefresh={onRefreshRouter}
          onConfigure={onConfigureRouter}
          onLogout={onLogoutRouter}
          onImport={onImportRouterClients}
        />
        <SpeedEnginePanel busyAction={busyAction} onInstall={onInstallOokla} />
      </div>

      <article className="panel">
        <div className="panel__header">
          <div>
            <span className="panel__eyebrow">Respuesta de seguridad</span>
            <h3>Cambiar contraseña Wi-Fi y expulsar un equipo</h3>
          </div>
          <WifiOff size={18} />
        </div>
        <div className="method-list">
          <div>
            <span>1</span>
            <p>Confirma el dispositivo desconocido con la ficha de evidencia y el modo presencia.</p>
          </div>
          <div>
            <span>2</span>
            <p>
              Si el router lo permite, usa <strong>Bloquear en router</strong>. Es un bloqueo MAC y
              puede ser evadido con MAC privada.
            </p>
          </div>
          <div>
            <span>3</span>
            <p>
              Para una expulsión real, entra al router y cambia la contraseña Wi-Fi por una
              contraseña larga y única. Usa WPA3 o WPA2-AES y desactiva WPS.
            </p>
          </div>
          <div>
            <span>4</span>
            <p>
              Vuelve a conectar solo tus equipos conocidos, ejecuta otro escaneo y crea una nueva
              línea base.
            </p>
          </div>
        </div>
        <div className="export-row">
          <button type="button" className="btn btn--violet" onClick={generatePassword}>
            <KeyRound size={16} /> Generar contraseña Wi-Fi segura
          </button>
          {routerStatus?.gateway_ip && (
            <a
              className="btn btn--primary"
              href={`http://${routerStatus.gateway_ip}`}
              target="_blank"
              rel="noreferrer"
            >
              Abrir panel del router
            </a>
          )}
          <a className="btn btn--ghost" href={api.exportUrl("md")} download>
            Exportar informe del incidente
          </a>
        </div>
        {strongPassword && (
          <div className="password-output">
            <span className="mono">{strongPassword}</span>
            <button type="button" className="icon-btn" onClick={() => void copyPassword()} aria-label="Copiar contraseña">
              <Copy size={15} />
            </button>
          </div>
        )}
        <div className="panel__footnote">
          Genera la contraseña, cámbiala en el panel del router y reconecta tus equipos. El panel no
          cambia la contraseña ni expulsa dispositivos sin una API de router validada y confirmación
          explícita.
        </div>
      </article>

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
            Autoriza todos los dispositivos del último escaneo. Cualquier equipo nuevo se marcará
            como <strong>No reconocido</strong> para que decidas si es tuyo; solo los bloqueados
            explícitamente aparecen como intrusos.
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
