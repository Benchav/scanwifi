import {
  Ban,
  Check,
  Clock3,
  Cpu,
  Fingerprint,
  Link2,
  Network,
  RefreshCw,
  Router,
  ShieldCheck,
  ShieldQuestion,
  Tag,
  Trash2,
  X,
} from "lucide-react";
import { useEffect, useState } from "react";
import type { DeviceProfile, IdentitySummary, RouterStatus } from "../types";
import {
  categoryLabel,
  confidenceClass,
  connectionSummary,
  deviceName,
  diagnosticStatusLabel,
  formatDateTime,
  formatRelative,
  nameSourceLabel,
  trustClass,
  trustLabel,
} from "../utils";
import { DeviceIcon } from "./DeviceTable";

interface DeviceDrawerProps {
  device: DeviceProfile | null;
  busyAction: string | null;
  routerStatus: RouterStatus | null;
  identities: IdentitySummary[];
  onClose: () => void;
  onAuthorize: (identifier: string, alias?: string, linkToMac?: string) => void;
  onSaveAlias: (identifier: string, alias: string) => void;
  onResolveName: (identifier: string) => void;
  onBlock: (identifier: string) => void;
  onBlockRouter: (identifier: string, mac: string) => void;
  onUnblockRouter: (identifier: string, mac: string) => void;
  onRemove: (identifier: string) => void;
}

export function DeviceDrawer({
  device,
  busyAction,
  routerStatus,
  identities,
  onClose,
  onAuthorize,
  onSaveAlias,
  onResolveName,
  onBlock,
  onBlockRouter,
  onUnblockRouter,
  onRemove,
}: DeviceDrawerProps) {
  const [alias, setAlias] = useState("");
  const [linkTarget, setLinkTarget] = useState("");

  useEffect(() => {
    const currentAlias = device?.alias?.startsWith("Dispositivo ")
      ? ""
      : device?.alias;
    setAlias(device?.display_name ?? currentAlias ?? device?.hostname ?? "");
    setLinkTarget("");
  }, [device]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  if (!device) return null;
  const identifier = device.mac ?? device.ip;
  const busy = busyAction !== null;
  const authorizing = busyAction === `trust:${identifier}`;
  const savingName = busyAction === `name:${identifier}`;
  const resolving = busyAction === `resolve:${identifier}`;
  const blocking = busyAction === `block:${identifier}`;
  const routerBusy = busyAction === `router:${identifier}`;
  const removing = busyAction === `remove:${identifier}`;
  const canLink =
    !device.is_gateway &&
    !device.is_local_host &&
    device.trust_status !== "AUTORIZADO" &&
    device.trust_status !== "GATEWAY";
  const linkCandidates = identities.filter(
    (identity) =>
      identity.trusted &&
      identity.expected_category !== "Router/AP" &&
      !(device.mac && identity.macs.includes(device.mac)) &&
      identity.macs.length > 0,
  );

  return (
    <div className="drawer-backdrop" onClick={onClose} role="presentation">
      <aside
        className="drawer"
        role="dialog"
        aria-modal="true"
        aria-label={`Detalle de ${deviceName(device)}`}
        onClick={(event) => event.stopPropagation()}
      >
        <div className="drawer__head">
          <div className="drawer__identity">
            <span className={`drawer__icon ${device.is_gateway ? "is-gateway" : ""}`}>
              <DeviceIcon device={device} />
            </span>
            <div>
              <span className="panel__eyebrow">Ficha técnica</span>
              <h2>{deviceName(device)}</h2>
              <span className={trustClass(device.trust_status)}>
                {trustLabel(device.trust_status)}
              </span>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Cerrar detalle">
            <X size={18} />
          </button>
        </div>

        {device.trust_note && <div className="drawer__note">{device.trust_note}</div>}
        {device.router_blocked && (
          <div className="drawer__note drawer__note--danger">
            <Router size={14} /> Bloqueado en router ·{" "}
            {device.router_block_method === "wifi-acl"
              ? "Control de acceso Wi-Fi"
              : device.router_block_method === "pause"
                ? "Internet pausado"
                : "Bloqueo de router"}
          </div>
        )}

        <div className="name-card">
          <div className="name-card__main">
            <span className="name-card__label">Nombre detectado</span>
            <strong>
              {device.display_name ?? device.alias ?? "El dispositivo no expone su nombre"}
            </strong>
            <em>
              {nameSourceLabel(device.name_source)}
              {device.name_confidence ? ` · confianza ${device.name_confidence}` : ""}
            </em>
          </div>
          {device.hostname && (
            <div className="name-card__technical">
              <span>Hostname técnico</span>
              <strong>{device.hostname}</strong>
            </div>
          )}
        </div>

        {device.name_candidates.length > 0 && (
          <details className="name-sources">
            <summary>Ver nombres encontrados ({device.name_candidates.length})</summary>
            <div className="name-sources__list">
              {device.name_candidates.slice(0, 10).map((candidate, index) => (
                <div key={`${candidate.value}-${index}`}>
                  <strong>{candidate.value}</strong>
                  <span>{nameSourceLabel(candidate.source)}</span>
                  <em>{candidate.weight}</em>
                </div>
              ))}
            </div>
          </details>
        )}

        <div className="drawer__section">
          <div className="drawer__section-title">
            <Network size={16} /> Diagnóstico de nombres
            <button
              type="button"
              className="btn btn--ghost btn--small"
              onClick={() => onResolveName(identifier)}
              disabled={busy}
            >
              <RefreshCw size={13} className={resolving ? "spin" : ""} />
              {resolving ? "Consultando..." : "Resolver nombres ahora"}
            </button>
          </div>
          {device.name_diagnostics.length === 0 ? (
            <p className="muted-text">
              Sin diagnóstico registrado. Ejecuta “Resolver nombres ahora”.
            </p>
          ) : (
            <div className="diagnostic-list">
              {device.name_diagnostics.map((item) => (
                <div
                  className={`diagnostic-row diagnostic-row--${item.status}`}
                  key={item.protocol}
                >
                  <span className="diagnostic-row__protocol">
                    {nameSourceLabel(item.protocol)}
                  </span>
                  <span className="diagnostic-row__status">
                    {diagnosticStatusLabel(item.status)}
                  </span>
                  <p>{item.detail}</p>
                </div>
              ))}
            </div>
          )}
          <p className="muted-text name-hint">
            Consulta mDNS, SSDP, WS-Discovery, NetBIOS, LLMNR, DNS inverso, SNMP y HTTP solo para
            este equipo. Solo se muestra un nombre si alguna fuente real lo expone.
          </p>
        </div>

        <div className="drawer__grid">
          <div className="detail-item">
            <span>Dirección IP</span>
            <strong>{device.ip}</strong>
          </div>
          <div className="detail-item">
            <span>Dirección MAC</span>
            <strong>{device.mac ?? "No detectada"}</strong>
            {device.mac_randomized && !device.is_gateway && <em>MAC aleatoria / privada</em>}
          </div>
          {device.linked_macs.length > 1 && (
            <div className="detail-item identity-links">
              <span>Identidad vinculada · {device.linked_macs.length} MACs</span>
              <div className="chip-grid">
                {device.linked_macs.map((mac) => (
                  <span
                    key={mac}
                    className={`chip chip--mono ${mac === device.mac ? "chip--current" : ""}`}
                  >
                    {mac}
                  </span>
                ))}
              </div>
            </div>
          )}
          <div className="detail-item">
            <span>Fabricante</span>
            <strong>{device.brand ?? "Desconocido"}</strong>
          </div>
          <div className="detail-item">
            <span>Modelo</span>
            <strong>{device.model ?? "—"}</strong>
          </div>
          <div className="detail-item">
            <span>Sistema operativo</span>
            <strong>{device.os_family}</strong>
          </div>
          <div className="detail-item">
            <span>Tipo de dispositivo</span>
            <strong>{categoryLabel(device.category)}</strong>
          </div>
          <div className="detail-item">
            <span>Conexión</span>
            <strong>{connectionSummary(device)}</strong>
          </div>
          <div className="detail-item">
            <span>Huella L7</span>
            <strong>{device.fingerprint_id ?? "No disponible"}</strong>
          </div>
        </div>

        {(device.router_source || device.router_hostname || device.router_rssi !== null) && (
          <div className="drawer__section router-evidence">
            <div className="drawer__section-title">
              <Router size={16} /> Datos reales del router
            </div>
            <div className="drawer__grid">
              <div className="detail-item">
                <span>Hostname DHCP</span>
                <strong>{device.router_hostname ?? "No expuesto"}</strong>
              </div>
              <div className="detail-item">
                <span>Interfaz</span>
                <strong>{device.router_interface ?? "—"}</strong>
              </div>
              <div className="detail-item">
                <span>Banda</span>
                <strong>{device.router_band ?? "—"}</strong>
              </div>
              <div className="detail-item">
                <span>Señal</span>
                <strong>{device.router_rssi !== null ? `${device.router_rssi} dBm` : "—"}</strong>
              </div>
              <div className="detail-item">
                <span>Estado en router</span>
                <strong>
                  {device.router_active === null
                    ? "—"
                    : device.router_active
                      ? "Activo"
                      : "Inactivo"}
                </strong>
              </div>
              <div className="detail-item">
                <span>Fuente</span>
                <strong>{device.router_source ?? "—"}</strong>
              </div>
            </div>
          </div>
        )}

        <div className="drawer__section">
          <div className="drawer__section-title">
            <ShieldQuestion size={16} /> Confianza de clasificación
          </div>
          <div className="confidence-row">
            <span className={confidenceClass(device.confidence)}>
              {device.confidence} · {device.confidence_score}
            </span>
            <div className="confidence-bar">
              <span style={{ width: `${Math.min(100, device.confidence_score)}%` }} />
            </div>
          </div>
        </div>

        <div className="drawer__section">
          <div className="drawer__section-title">
            <Clock3 size={16} /> Historial de observación
          </div>
          <div className="timeline">
            <div>
              <span>Primera vez</span>
              <strong>{formatDateTime(device.first_seen)}</strong>
              <em>{device.is_new ? "Detectado por primera vez" : formatRelative(device.first_seen)}</em>
            </div>
            <div>
              <span>Última vez</span>
              <strong>{formatDateTime(device.last_seen)}</strong>
              <em>{formatRelative(device.last_seen)}</em>
            </div>
          </div>
        </div>

        <div className="drawer__section">
          <div className="drawer__section-title">
            <Network size={16} /> Puertos y servicios
          </div>
          {device.open_ports.length > 0 ? (
            <div className="chip-grid">
              {device.open_ports.map((port) => (
                <span key={port} className="chip chip--mono">
                  {port}
                </span>
              ))}
            </div>
          ) : (
            <p className="muted-text">No se detectaron puertos TCP de alta señal abiertos.</p>
          )}
          {device.services.length > 0 && (
            <div className="service-list">
              {device.services.map((service) => (
                <span key={service}>
                  <Cpu size={12} /> {service}
                </span>
              ))}
            </div>
          )}
        </div>

        <div className="drawer__section">
          <div className="drawer__section-title">
            <Fingerprint size={16} /> Evidencia de clasificación
          </div>
          {device.evidence.length > 0 ? (
            <div className="evidence-list">
              {device.evidence.slice(0, 12).map((item, index) => (
                <div className="evidence-item" key={`${item.source}-${index}`}>
                  <span>{item.source}</span>
                  <p>{item.detail}</p>
                  {item.weight > 0 && <em>+{item.weight}</em>}
                </div>
              ))}
            </div>
          ) : (
            <p className="muted-text">Sin evidencia adicional registrada.</p>
          )}
        </div>

        <div className="drawer__section">
          <div className="drawer__section-title">
            <Tag size={16} /> Nombre exacto y autorización
          </div>
          <label className="field">
            <span>Nombre visible del dispositivo</span>
            <input
              value={alias}
              onChange={(event) => setAlias(event.target.value)}
              placeholder="Ej. TV Sala, Laptop de Joshua, iPhone de mamá"
            />
          </label>
          {!device.display_name && (
            <p className="muted-text name-hint">
              Este equipo no anuncia su nombre por mDNS, SSDP, NetBIOS ni DNS. Asigna uno exacto
              aquí; se guardará y aparecerá en todos los escaneos. También puedes ejecutar
              “Resolver nombres ahora” en el diagnóstico.
            </p>
          )}
          {canLink && linkCandidates.length > 0 && (
            <label className="field">
              <span>
                <Link2 size={12} /> Vincular a un equipo conocido (si cambió su MAC privada)
              </span>
              <select
                value={linkTarget}
                onChange={(event) => setLinkTarget(event.target.value)}
              >
                <option value="">No vincular: autorizar como identidad propia</option>
                {linkCandidates.map((identity) => {
                  const details = [
                    identity.expected_category,
                    identity.last_ip ? `IP ${identity.last_ip}` : null,
                    identity.macs.length > 1
                      ? `${identity.macs.length} MACs`
                      : identity.primary_mac,
                  ].filter(Boolean);
                  return (
                    <option key={identity.primary_mac} value={identity.primary_mac}>
                      {identity.label || "Sin nombre"}
                      {details.length > 0 ? ` · ${details.join(" · ")}` : ""}
                    </option>
                  );
                })}
              </select>
            </label>
          )}
          <div className="drawer__actions">
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => onSaveAlias(identifier, alias.trim())}
              disabled={busy || !alias.trim()}
            >
              <Tag size={16} /> {savingName ? "Guardando..." : "Guardar nombre"}
            </button>
            <button
              type="button"
              className="btn btn--primary"
              onClick={() =>
                onAuthorize(identifier, alias.trim() || undefined, linkTarget || undefined)
              }
              disabled={busy}
            >
              <Check size={16} />{" "}
              {authorizing
                ? linkTarget
                  ? "Vinculando..."
                  : "Autorizando..."
                : linkTarget
                  ? "Vincular y autorizar"
                  : "Autorizar"}
            </button>
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => {
                const extra =
                  device.linked_macs.length > 1
                    ? " Se marcarán todas las MAC vinculadas a esta identidad."
                    : "";
                if (
                  window.confirm(
                    `¿Marcar ${deviceName(device)} como bloqueado solo en el inventario? Esto no lo expulsa de la red.${extra}`,
                  )
                ) {
                  onBlock(identifier);
                }
              }}
              disabled={busy}
            >
              <Ban size={16} /> {blocking ? "Marcando..." : "Bloquear en inventario"}
            </button>
            {routerStatus?.supports_block &&
              device.mac &&
              !device.is_gateway &&
              !device.is_local_host &&
              (device.router_blocked ? (
                <button
                  type="button"
                  className="btn btn--primary"
                  onClick={() => {
                    if (window.confirm(`¿Desbloquear ${deviceName(device)} en el router?`)) {
                      onUnblockRouter(identifier, device.mac ?? "");
                    }
                  }}
                  disabled={busy}
                >
                  <Router size={16} />{" "}
                  {routerBusy ? "Desbloqueando..." : "Desbloquear en router"}
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn--danger"
                  onClick={() => {
                    if (
                      window.confirm(
                        `¿Bloquear ${deviceName(device)} en el router? Se aplicará en la red real.`,
                      )
                    ) {
                      onBlockRouter(identifier, device.mac ?? "");
                    }
                  }}
                  disabled={busy}
                >
                  <Router size={16} /> {routerBusy ? "Bloqueando..." : "Bloquear en router"}
                </button>
              ))}
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => {
                if (window.confirm(`¿Quitar ${deviceName(device)} del inventario?`)) {
                  onRemove(identifier);
                }
              }}
              disabled={busy}
            >
              <Trash2 size={16} /> {removing ? "Quitando..." : "Quitar"}
            </button>
          </div>
          <div className="drawer__hint">
            <ShieldCheck size={14} />
            Si un teléfono cambió su MAC privada, vincúlalo con su equipo conocido: el nombre,
            la autorización y el bloqueo de inventario se comparten entre todas las MAC de la
            identidad. El bloqueo real en router se aplica a la MAC actual y se puede deshacer
            con “Desbloquear en router”.
          </div>
          {routerStatus && !routerStatus.supports_block && (
            <p className="muted-text name-hint">
              {routerStatus.detected && (routerStatus.connected || routerStatus.session_active)
                ? "Este firmware no expuso un método de bloqueo/desbloqueo real validado. Usa el panel del router o cambia la contraseña Wi-Fi."
                : "Conecta el router en Ajustes → Router y DHCP para habilitar el bloqueo y desbloqueo real en la red."}
            </p>
          )}
        </div>
      </aside>
    </div>
  );
}
