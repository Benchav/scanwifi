import {
  ExternalLink,
  KeyRound,
  LogOut,
  RefreshCw,
  Router,
  ShieldAlert,
  Upload,
  Wifi,
} from "lucide-react";
import { useState } from "react";
import type { RouterClient, RouterStatus } from "../types";
import { formatDateTime } from "../utils";

interface RouterPanelProps {
  status: RouterStatus | null;
  busyAction: string | null;
  onRefresh: (force?: boolean) => Promise<RouterStatus | null>;
  onConfigure: (
    username: string,
    password: string,
    provider?: string,
    baseUrl?: string,
  ) => Promise<RouterStatus | null>;
  onLogout: () => Promise<RouterStatus | null>;
  onImport: (clients: RouterClient[]) => Promise<RouterStatus | null>;
}

const PROVIDER_LABELS: Record<string, string> = {
  generic: "Panel web genérico",
  tr064: "TR-064",
  hitron: "Hitron / CHITA",
  huawei: "Huawei / ONT",
};

const LOGIN_METHOD_LABELS: Record<string, string> = {
  form: "Formulario web",
  basic: "HTTP Basic",
  digest: "HTTP Digest",
  "hitron-json": "API Hitron",
  "tr064-none": "TR-064 sin autenticación",
};

export function RouterPanel({
  status,
  busyAction,
  onRefresh,
  onConfigure,
  onLogout,
  onImport,
}: RouterPanelProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [provider, setProvider] = useState("auto");
  const [baseUrl, setBaseUrl] = useState("");
  const [importText, setImportText] = useState("");
  const [saving, setSaving] = useState(false);

  const connect = async () => {
    setSaving(true);
    try {
      const result = await onConfigure(
        username,
        password,
        provider === "auto" ? undefined : provider,
        baseUrl.trim() || undefined,
      );
      if (result?.session_active) {
        setPassword("");
      }
    } finally {
      setSaving(false);
    }
  };

  const logout = async () => {
    await onLogout();
    setPassword("");
  };

  const parseImport = (): RouterClient[] => {
    const text = importText.trim();
    if (!text) return [];
    try {
      const payload = JSON.parse(text) as unknown;
      const rows = Array.isArray(payload)
        ? payload
        : typeof payload === "object" && payload !== null
          ? Object.values(payload).find(Array.isArray) ?? []
          : [];
      return rows
        .filter((row): row is Record<string, unknown> => typeof row === "object" && row !== null)
        .map((row) => ({
          mac: String(row.mac ?? row.MAC ?? row.macAddress ?? ""),
          ip: String(row.ip ?? row.IP ?? row.ipAddress ?? ""),
          hostname: String(row.hostname ?? row.hostName ?? row.name ?? ""),
          active: null,
          interface_type: null,
          band: null,
          rssi: null,
          lease_seconds: null,
          blocked: null,
          block_method: null,
          source: "import",
        }))
        .filter((row) => row.mac || row.ip);
    } catch {
      return text
        .split(/\r?\n/)
        .map((line) => line.split(/[,;\t]/).map((value) => value.trim()))
        .filter((parts) => parts.length >= 2 && (parts[0] || parts[1]))
        .map((parts) => ({
          mac: parts[0] || null,
          ip: parts[1] || null,
          hostname: parts[2] || null,
          active: null,
          interface_type: null,
          band: null,
          rssi: null,
          lease_seconds: null,
          blocked: null,
          block_method: null,
          source: "import",
        }));
    }
  };

  const adminHref =
    status?.admin_url ?? (status?.gateway_ip ? `http://${status.gateway_ip}` : null);

  return (
    <article className="panel">
      <div className="panel__header">
        <div>
          <span className="panel__eyebrow">Integración local</span>
          <h3>Router y DHCP</h3>
        </div>
        <span
          className={`badge ${
            status?.session_active
              ? "badge--authorized"
              : status?.detected
                ? "badge--unverified"
                : "badge--gateway"
          }`}
        >
          <Router size={13} />{" "}
          {status?.session_active
            ? "Sesión activa"
            : status?.detected
              ? "Sin sesión"
              : "Sin detectar"}
        </span>
      </div>

      {status?.detected ? (
        <div className="router-summary">
          <div>
            <span>Proveedor</span>
            <strong>
              {status.provider
                ? PROVIDER_LABELS[status.provider] ?? status.provider
                : "Detectado"}
            </strong>
          </div>
          <div>
            <span>Modelo</span>
            <strong>{status.model ?? "No expuesto"}</strong>
          </div>
          <div>
            <span>Firmware</span>
            <strong>{status.firmware ?? "No expuesto"}</strong>
          </div>
          <div>
            <span>Gateway</span>
            <strong>{status.gateway_ip ?? "—"}</strong>
          </div>
          <div>
            <span>Clientes reales</span>
            <strong>{status.clients.length}</strong>
          </div>
          <div>
            <span>Sesión</span>
            <strong>
              {status.session_active
                ? status.session_started_at
                  ? `Activa desde ${formatDateTime(status.session_started_at)}`
                  : "Activa"
                : "Inactiva"}
            </strong>
          </div>
          {status.login_method && (
            <div>
              <span>Método</span>
              <strong>
                {LOGIN_METHOD_LABELS[status.login_method] ?? status.login_method}
              </strong>
            </div>
          )}
          {status.admin_title && (
            <div>
              <span>Panel</span>
              <strong title={status.admin_title}>{status.admin_title}</strong>
            </div>
          )}
        </div>
      ) : (
        <p className="panel-copy">
          Detecta el panel del router en la puerta de enlace: Hitron/CHITA, Huawei ONT,
          TR-064 o panel web genérico con formulario de acceso o autenticación HTTP Basic/Digest.
          Solo se usan las credenciales que escribas aquí; no se prueban contraseñas por defecto
          ni se guardan en disco.
        </p>
      )}

      {status?.error && <div className="drawer__note">{status.error}</div>}

      <div className="router-form">
        <label className="field">
          <span>Proveedor</span>
          <select value={provider} onChange={(event) => setProvider(event.target.value)}>
            <option value="auto">Detectar automáticamente</option>
            <option value="huawei">Huawei / ONT</option>
            <option value="generic">Panel web genérico</option>
            <option value="tr064">TR-064 estándar</option>
            <option value="hitron">Hitron / CHITA</option>
          </select>
        </label>
        <label className="field">
          <span>URL local opcional</span>
          <input
            value={baseUrl}
            onChange={(event) => setBaseUrl(event.target.value)}
            placeholder="http://192.168.1.1"
          />
        </label>
        <label className="field">
          <span>Usuario del router (si aplica)</span>
          <input
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            autoComplete="username"
            placeholder="Administrador"
          />
        </label>
        <label className="field">
          <span>Contraseña</span>
          <input
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete="current-password"
            placeholder="Solo se envía al backend local"
          />
        </label>
      </div>

      <div className="panel__footnote">
        <KeyRound size={13} /> Las credenciales y cookies de sesión se mantienen solo en memoria
        del servidor. Al cerrar sesión o salir de la aplicación se descartan; no se guardan en
        SQLite, reportes ni git.
      </div>

      <div className="export-row">
        <button
          type="button"
          className="btn btn--ghost"
          onClick={() => void onRefresh(true)}
          disabled={busyAction !== null}
        >
          <RefreshCw size={16} className={busyAction === "router-config" ? "spin" : ""} />
          Detectar router
        </button>
        <button
          type="button"
          className="btn btn--primary"
          onClick={() => void connect()}
          disabled={(!username && !password) || saving || busyAction !== null}
        >
          <Wifi size={16} /> {saving ? "Conectando..." : "Conectar e iniciar sesión"}
        </button>
        {status?.session_active && (
          <button
            type="button"
            className="btn btn--ghost"
            onClick={() => void logout()}
            disabled={busyAction !== null}
          >
            <LogOut size={16} /> Cerrar sesión
          </button>
        )}
        {adminHref && (
          <a className="btn btn--ghost" href={adminHref} target="_blank" rel="noreferrer">
            <ExternalLink size={16} /> Abrir router
          </a>
        )}
      </div>

      <div className="settings-note">
        <ShieldAlert size={15} />
        <span>
          {status?.detected
            ? status.supports_block
              ? `Bloqueo real disponible: ${[
                  status.supports_wifi_access_control ? "control de acceso Wi-Fi" : null,
                  status.supports_pause ? "pausa de Internet" : null,
                ]
                  .filter(Boolean)
                  .join(" y ")}.`
              : status.session_active
                ? "Sesión iniciada, pero este router no expone un método de bloqueo/desbloqueo real validado."
                : status.connected
                  ? "El router no expuso un método de bloqueo/desbloqueo real validado."
                  : "Inicia sesión con las credenciales locales para habilitar el bloqueo y desbloqueo real."
            : "El bloqueo real y el cambio de contraseña requieren una API de router compatible."}
        </span>
      </div>

      <details className="name-sources">
        <summary>Importar lista de clientes de un router no compatible</summary>
        <p className="muted-text">
          Pega JSON o líneas CSV con MAC, IP y hostname. Es una alternativa real cuando el router
          no tiene API local.
        </p>
        <textarea
          className="import-textarea"
          value={importText}
          onChange={(event) => setImportText(event.target.value)}
          placeholder="AA:BB:CC:DD:EE:FF,192.168.1.20,Sala TV"
        />
        <button
          type="button"
          className="btn btn--ghost"
          onClick={() => void onImport(parseImport())}
          disabled={!importText.trim() || busyAction !== null}
        >
          <Upload size={16} /> Importar clientes
        </button>
      </details>
    </article>
  );
}
