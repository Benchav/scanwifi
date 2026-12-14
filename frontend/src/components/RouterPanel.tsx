import { ExternalLink, KeyRound, RefreshCw, Router, ShieldAlert, Upload, Wifi } from "lucide-react";
import { useState } from "react";
import type { RouterClient, RouterStatus } from "../types";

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
  onImport: (clients: RouterClient[]) => Promise<RouterStatus | null>;
}

export function RouterPanel({
  status,
  busyAction,
  onRefresh,
  onConfigure,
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
      await onConfigure(
        username,
        password,
        provider === "auto" ? undefined : provider,
        baseUrl.trim() || undefined,
      );
    } finally {
      setSaving(false);
    }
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

  return (
    <article className="panel">
      <div className="panel__header">
        <div>
          <span className="panel__eyebrow">Integración local</span>
          <h3>Router y DHCP</h3>
        </div>
        <Router size={18} />
      </div>

      {status?.detected ? (
        <div className="router-summary">
          <div>
            <span>Proveedor</span>
            <strong>{status.provider ?? "Detectado"}</strong>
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
        </div>
      ) : (
        <p className="panel-copy">
          Detecta si el router expone una lista de clientes DHCP. En Hitron/CHITA se consultan
          <span className="mono"> /1/Device/Hosts</span> y{" "}
          <span className="mono">/1/Device/WiFi/Client</span>. Si el firmware no los expone, el
          panel usará presencia, importación de clientes y nombres manuales, sin inventar datos.
        </p>
      )}

      {status?.error && <div className="drawer__note">{status.error}</div>}

      <div className="router-form">
        <label className="field">
          <span>Proveedor</span>
          <select value={provider} onChange={(event) => setProvider(event.target.value)}>
            <option value="auto">Detectar automáticamente</option>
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
          <span>Usuario del router</span>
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
        <KeyRound size={13} /> Las credenciales se mantienen solo en memoria durante esta sesión del
        servidor. No se guardan en SQLite, reportes ni git.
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
          disabled={!username || !password || saving || busyAction !== null}
        >
          <Wifi size={16} /> {saving ? "Conectando..." : "Conectar y leer clientes"}
        </button>
        {status?.gateway_ip && (
          <a
            className="btn btn--ghost"
            href={`http://${status.gateway_ip}`}
            target="_blank"
            rel="noreferrer"
          >
            <ExternalLink size={16} /> Abrir router
          </a>
        )}
      </div>

      <div className="settings-note">
        <ShieldAlert size={15} />
        <span>
          {status?.detected
            ? status.connected
              ? status.supports_block
                ? `Bloqueo real disponible: ${[
                    status.supports_wifi_access_control ? "control de acceso Wi-Fi" : null,
                    status.supports_pause ? "pausa de Internet" : null,
                  ]
                    .filter(Boolean)
                    .join(" y ")}.`
                : "El router no expuso un método de bloqueo/desbloqueo real validado."
              : "Conecta con las credenciales locales para habilitar el bloqueo y desbloqueo real."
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
