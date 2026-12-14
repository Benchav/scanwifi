import { Check, Circle, RefreshCw, Square, Tag, WifiOff, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { PresenceDevice, PresenceSession } from "../types";
import { formatDateTime } from "../utils";

interface ValidationPanelProps {
  onClose: () => void;
  onSaveAlias: (identifier: string, alias: string) => Promise<void>;
}

export function ValidationPanel({ onClose, onSaveAlias }: ValidationPanelProps) {
  const [session, setSession] = useState<PresenceSession | null>(null);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<PresenceDevice | null>(null);
  const [alias, setAlias] = useState("");
  const [savedMessage, setSavedMessage] = useState<string | null>(null);
  const startedRef = useRef(false);

  const start = useCallback(async () => {
    setStarting(true);
    setError(null);
    try {
      const response = await api.startValidation(180);
      setSession(response.session);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "No se pudo iniciar la validación.");
    } finally {
      setStarting(false);
    }
  }, []);

  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;
    void start();
  }, [start]);

  useEffect(() => {
    if (!session) return;
    let cancelled = false;
    const timer = window.setInterval(async () => {
      try {
        const next = await api.validationState(session.session_id);
        if (!cancelled) setSession(next);
      } catch {
        // Keep the last snapshot if a poll fails.
      }
    }, 2000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [session?.session_id]);

  const stop = async () => {
    if (!session) {
      onClose();
      return;
    }
    try {
      const stopped = await api.stopValidation(session.session_id);
      setSession(stopped);
    } catch {
      // Closing is still allowed.
    }
    onClose();
  };

  const saveName = async () => {
    if (!selected || !alias.trim()) return;
    const identifier = selected.mac ?? selected.ip;
    await onSaveAlias(identifier, alias.trim());
    setSavedMessage(`Nombre guardado para ${selected.ip}.`);
    setAlias("");
    try {
      if (session) setSession(await api.validationState(session.session_id));
    } catch {
      // The parent refresh is enough.
    }
  };

  const disappeared = session?.devices.filter((device) => device.disappeared_at) ?? [];

  const stateLabel = (device: PresenceDevice) => {
    if (device.online) return "En línea";
    if (device.disappeared_at) return "Desaparecido";
    return "Sin respuesta";
  };

  return (
    <div className="validation-backdrop" role="presentation" onClick={() => void stop()}>
      <section
        className="validation-panel"
        role="dialog"
        aria-modal="true"
        aria-label="Validación de dispositivos por presencia"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="validation-panel__head">
          <div>
            <span className="panel__eyebrow">Validación física</span>
            <h2>Vincular dispositivo por presencia</h2>
          </div>
          <button type="button" className="icon-btn" onClick={() => void stop()} aria-label="Cerrar">
            <X size={18} />
          </button>
        </header>

        {error && <div className="drawer__note">{error}</div>}
        {!session ? (
          <div className="validation-empty">
            <WifiOff size={30} />
            <strong>{starting ? "Iniciando monitorización..." : "Monitorización detenida"}</strong>
            <span>Inicia la sesión para detectar cuándo un dispositivo aparece o desaparece.</span>
            <button type="button" className="btn btn--primary" onClick={() => void start()}>
              <RefreshCw size={16} /> Iniciar validación
            </button>
          </div>
        ) : (
          <>
            <div className="validation-instructions">
              <WifiOff size={18} />
              <div>
                <strong>{session.instruction}</strong>
                <span>
                  Sesión activa · fiabilidad {session.reliability} · termina{" "}
                  {formatDateTime(session.expires_at)}
                </span>
              </div>
            </div>

            <div className="validation-layout">
              <div className="validation-list">
                <div className="validation-list__head">
                  <strong>Dispositivos monitorizados</strong>
                  <span>{session.devices.length}</span>
                </div>
                {session.devices.map((device) => (
                  <button
                    type="button"
                    key={device.ip}
                    className={`validation-device ${
                      selected?.ip === device.ip ? "is-selected" : ""
                    } ${device.online ? "is-online" : device.disappeared_at ? "is-offline" : "is-unknown"}`}
                    onClick={() => {
                      setSelected(device);
                      setAlias(device.display_name ?? device.hostname ?? "");
                      setSavedMessage(null);
                    }}
                  >
                    <span className="validation-device__state">
                      <Circle size={10} fill="currentColor" />
                    </span>
                    <div>
                      <strong>{device.display_name ?? "Nombre no expuesto"}</strong>
                      <span>
                        {device.ip} · {device.os_family} · {device.category}
                      </span>
                    </div>
                    <em>{stateLabel(device)}</em>
                  </button>
                ))}
              </div>

              <div className="validation-detail">
                {selected ? (
                  <>
                    <span className="panel__eyebrow">Vincular equipo</span>
                    <h3>{selected.display_name ?? "Nombre no expuesto"}</h3>
                    <p>
                      {selected.ip} · {selected.mac ?? "MAC no disponible"}
                    </p>
                    <p className="muted-text">
                      {selected.online
                        ? "Apaga el Wi-Fi de este dispositivo y espera a que cambie a Desaparecido."
                        : selected.disappeared_at
                          ? "Este dispositivo desapareció de la red. Si es el que acabas de apagar, ponle su nombre real."
                          : "El dispositivo no respondió a ICMP/TCP. Puede estar en reposo, apagado o bloquear sondas. Enciende su Wi-Fi y espera a que aparezca en línea."}
                    </p>
                    <label className="field">
                      <span>Nombre exacto que reconoces</span>
                      <input
                        value={alias}
                        onChange={(event) => setAlias(event.target.value)}
                        placeholder="Ej. iPhone de Joshua, TV sala"
                      />
                    </label>
                    <button
                      type="button"
                      className="btn btn--primary"
                      onClick={() => void saveName()}
                      disabled={!alias.trim()}
                    >
                      <Tag size={16} /> Guardar nombre
                    </button>
                    {savedMessage && (
                      <p className="validation-saved">
                        <Check size={14} /> {savedMessage}
                      </p>
                    )}
                    <div className="validation-events">
                      {selected.events.length === 0 && (
                        <span className="muted-text">Sin cambios de presencia todavía.</span>
                      )}
                      {selected.events.map((event, index) => (
                        <span key={`${event}-${index}`}>{event}</span>
                      ))}
                    </div>
                  </>
                ) : (
                  <div className="validation-empty validation-empty--small">
                    <Tag size={24} />
                    <strong>Selecciona un dispositivo</strong>
                    <span>Elige el equipo que acabas de apagar para vincularlo con un nombre real.</span>
                  </div>
                )}
              </div>
            </div>

            {disappeared.length > 0 && (
              <div className="validation-changes">
                <strong>Cambios recientes</strong>
                {disappeared.slice(-6).map((device) => (
                  <span key={device.ip}>
                    {device.ip} · {device.display_name ?? "Nombre no expuesto"} ·{" "}
                    {device.online ? "en línea" : "desapareció"}
                  </span>
                ))}
              </div>
            )}

            <div className="validation-actions">
              <button type="button" className="btn btn--ghost" onClick={() => void stop()}>
                <Square size={15} /> Detener validación
              </button>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
