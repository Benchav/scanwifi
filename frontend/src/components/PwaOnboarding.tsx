import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Database,
  Download,
  Lock,
  MonitorPlay,
  RefreshCw,
  ShieldCheck,
  Wifi,
  X,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { PwaController } from "../hooks/usePwa";
import type { WifiStatus } from "../types";

interface PwaOnboardingProps {
  pwa: PwaController;
  wifi: WifiStatus | null;
  refreshing: boolean;
  pendingScan: boolean;
  onClose: () => void;
  onGrantNetwork: () => void;
  onRefreshWifi: () => void;
}

function notificationLabel(permission: PwaController["notificationPermission"]): string {
  switch (permission) {
    case "granted":
      return "Notificaciones activadas";
    case "denied":
      return "Notificaciones bloqueadas";
    case "unsupported":
      return "No disponibles en este navegador";
    default:
      return "Sin solicitar";
  }
}

export function PwaOnboarding({
  pwa,
  wifi,
  refreshing,
  pendingScan,
  onClose,
  onGrantNetwork,
  onRefreshWifi,
}: PwaOnboardingProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const previousConsent = useRef(pwa.networkConsent);
  const [installNote, setInstallNote] = useState<string | null>(null);
  const [notificationNote, setNotificationNote] = useState<string | null>(null);
  const [storageNote, setStorageNote] = useState<string | null>(null);

  const preferredAction: "network" | "install" | "close" =
    pwa.onboardingFocus === "install" && pwa.canInstall
      ? "install"
      : !pwa.networkConsent
        ? "network"
        : pwa.canInstall
          ? "install"
          : "close";

  useEffect(() => {
    const previousFocus = document.activeElement as HTMLElement | null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const timer = window.setTimeout(() => {
      const target =
        dialogRef.current?.querySelector<HTMLElement>('[data-autofocus="true"]') ??
        dialogRef.current?.querySelector<HTMLElement>("button, [href]");
      target?.focus();
    }, 40);

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== "Tab" || !dialogRef.current) return;
      const focusable = Array.from(
        dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((element) => element.offsetParent !== null);
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", onKeyDown);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = previousOverflow;
      previousFocus?.focus?.();
    };
  }, [onClose]);

  useEffect(() => {
    if (!previousConsent.current && pwa.networkConsent) {
      const target =
        dialogRef.current?.querySelector<HTMLElement>('[data-autofocus="true"]') ??
        dialogRef.current?.querySelector<HTMLElement>(".pwa-card--install button") ??
        dialogRef.current?.querySelector<HTMLElement>(".pwa-panel__foot button");
      target?.focus();
    }
    previousConsent.current = pwa.networkConsent;
  }, [pwa.networkConsent]);

  const handleInstall = async () => {
    setInstallNote(null);
    const outcome = await pwa.requestInstall();
    if (outcome === "accepted") {
      setInstallNote("Aplicación instalada. Ya puedes abrirla desde Inicio o la barra de tareas.");
    } else if (outcome === "unavailable") {
      setInstallNote(
        "La instalación automática no está disponible en esta ventana. Usa el menú de Microsoft Edge: Aplicaciones → Instalar este sitio como aplicación.",
      );
    } else if (outcome === "error") {
      setInstallNote("No se pudo abrir el instalador del navegador. Inténtalo desde el menú de Edge.");
    }
  };

  const handleNotifications = async () => {
    setNotificationNote(null);
    try {
      const result = await pwa.requestNotifications();
      if (result === "denied") {
        setNotificationNote(
          "El navegador bloqueó las notificaciones. Puedes reactivarlas desde la configuración del sitio.",
        );
      }
    } catch {
      setNotificationNote("No se pudo solicitar el permiso de notificaciones.");
    }
  };

  const handleStorage = async () => {
    setStorageNote(null);
    const persisted = await pwa.requestPersistentStorage();
    setStorageNote(
      persisted
        ? "Almacenamiento persistente concedido para esta aplicación."
        : "El navegador no concedió almacenamiento persistente; la app seguirá funcionando igualmente.",
    );
  };

  const hasNearbyNetworks = (wifi?.networks.length ?? 0) > 0;

  return (
    <div className="pwa-backdrop" role="presentation" onClick={onClose}>
      <section
        className="pwa-panel"
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="pwa-onboarding-title"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="pwa-panel__head">
          <div className="pwa-panel__title">
            <img src="/icons/icon-192.png" alt="" className="pwa-panel__logo" />
            <div>
              <span className="panel__eyebrow">Aplicación de escritorio local</span>
              <h2 id="pwa-onboarding-title">Permisos y experiencia nativa</h2>
              <p>
                Scan WiFi JoshBen se ejecuta solo en este equipo. Nada de tu red se envía a la
                nube.
              </p>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Cerrar">
            <X size={18} />
          </button>
        </header>

        <div className="pwa-pills" aria-label="Características de seguridad">
          <span>
            <Lock size={13} /> Servidor 127.0.0.1
          </span>
          <span>
            <ShieldCheck size={13} /> Sin cuenta cloud
          </span>
          <span>
            <Database size={13} /> Datos en SQLite local
          </span>
        </div>

        {pendingScan && !pwa.networkConsent && (
          <div className="pwa-callout pwa-callout--info">
            <ShieldCheck size={17} />
            <div>
              <strong>Escaneo pendiente</strong>
              <span>Al permitir el acceso a la red local continuaremos con el escaneo solicitado.</span>
            </div>
          </div>
        )}

        <div className="pwa-grid">
          <article className="pwa-card pwa-card--network">
            <div className="pwa-card__head">
              <span className="pwa-card__icon">
                <Wifi size={18} />
              </span>
              <div>
                <h3>Acceso a la red local</h3>
                <span className="pwa-card__eyebrow">Permiso principal</span>
              </div>
              <span className={`pwa-state ${pwa.networkConsent ? "is-ok" : "is-required"}`}>
                {pwa.networkConsent ? "Concedido" : "Requerido"}
              </span>
            </div>
            <p>
              Autoriza el descubrimiento de dispositivos en tu subred privada, el diagnóstico
              Wi-Fi y la consulta de tu router local. El navegador no concede acceso directo a la
              LAN: lo ejecuta el servicio local con tu consentimiento.
            </p>
            {pwa.networkConsent ? (
              <div className="pwa-card__actions">
                <span className="pwa-check">
                  <CheckCircle2 size={16} /> Permiso activo para este equipo
                </span>
                <button
                  type="button"
                  className="btn btn--ghost btn--small"
                  onClick={pwa.revokeNetworkConsent}
                >
                  Revocar permiso
                </button>
              </div>
            ) : (
              <div className="pwa-card__actions">
                <button
                  type="button"
                  className="btn btn--primary"
                  onClick={onGrantNetwork}
                  data-autofocus={preferredAction === "network" ? "true" : undefined}
                >
                  <ShieldCheck size={16} /> Permitir acceso a la red local
                </button>
              </div>
            )}
          </article>

          <article className="pwa-card pwa-card--install">
            <div className="pwa-card__head">
              <span className="pwa-card__icon">
                <MonitorPlay size={18} />
              </span>
              <div>
                <h3>Instalar como aplicación nativa</h3>
                <span className="pwa-card__eyebrow">Paso final en Microsoft Edge</span>
              </div>
              {pwa.standalone && (
                <span className="pwa-state is-ok">
                  <CheckCircle2 size={13} /> Activa
                </span>
              )}
            </div>
            <p>
              Edge exige una confirmación manual por seguridad para instalar una PWA. Esta
              pestaña es solo el paso de instalación; no es la aplicación instalada.
            </p>
            {!pwa.standalone && !pwa.installed && (
              <ol className="pwa-steps">
                <li>
                  Pulsa <strong>Instalar aplicación</strong> y acepta el diálogo de Microsoft
                  Edge.
                </li>
                <li>La app se abrirá en su propia ventana, sin barra de direcciones.</li>
                <li>
                  Después ábrela desde Inicio → <strong>Scan WiFi JoshBen</strong> o con el
                  acceso <strong>Abrir Scan WiFi JoshBen</strong>.
                </li>
              </ol>
            )}
            {pwa.standalone ? (
              <div className="pwa-check">
                <CheckCircle2 size={16} /> Ya estás usando la aplicación instalada.
              </div>
            ) : pwa.installed ? (
              <div className="pwa-check">
                <CheckCircle2 size={16} /> Aplicación instalada. Ábrela desde Inicio.
              </div>
            ) : pwa.canInstall ? (
              <div className="pwa-card__actions">
                <button
                  type="button"
                  className="btn btn--primary"
                  onClick={() => void handleInstall()}
                  disabled={pwa.installing}
                  data-autofocus={preferredAction === "install" ? "true" : undefined}
                >
                  <Download size={16} />
                  {pwa.installing ? "Abriendo instalador..." : "Instalar aplicación"}
                </button>
              </div>
            ) : (
              <div className="pwa-inline-note">
                <Download size={15} />
                <span>
                  En Microsoft Edge abre el menú <strong>… → Aplicaciones → Instalar este sitio
                  como aplicación</strong>. La opción aparecerá automáticamente cuando Edge
                  termine de validar la PWA.
                </span>
              </div>
            )}
            {installNote && <div className="pwa-inline-note">{installNote}</div>}
          </article>

          <article className="pwa-card">
            <div className="pwa-card__head">
              <span className="pwa-card__icon">
                <Wifi size={18} />
              </span>
              <div>
                <h3>Wi-Fi y ubicación de Windows</h3>
                <span className="pwa-card__eyebrow">Diagnóstico del sistema</span>
              </div>
              {wifi?.connected ? (
                <span className="pwa-state is-ok">
                  <CheckCircle2 size={13} /> Conectado
                </span>
              ) : wifi?.error ? (
                <span className="pwa-state is-warn">
                  <AlertTriangle size={13} /> Aviso
                </span>
              ) : (
                <span className="pwa-state is-neutral">Comprobando</span>
              )}
            </div>
            {wifi?.error ? (
              <p className="pwa-danger">
                No se pudo consultar Wi-Fi: {wifi.error}
              </p>
            ) : wifi?.connected ? (
              <p>
                Red actual: <strong>{wifi.ssid ?? "Wi-Fi"}</strong>
                {wifi.band ? ` · ${wifi.band}` : ""}
                {wifi.channel ? ` · canal ${wifi.channel}` : ""}.{" "}
                {hasNearbyNetworks
                  ? `${wifi.networks.length} redes cercanas visibles.`
                  : "No se listan redes cercanas."}
              </p>
            ) : (
              <p>Comprobando el adaptador Wi-Fi y la lista de redes cercanas…</p>
            )}
            {!hasNearbyNetworks && (
              <div className="pwa-inline-note">
                <AlertTriangle size={15} />
                <span>
                  Para listar redes cercanas, activa la ubicación en Windows:{" "}
                  <strong>Configuración → Privacidad y seguridad → Ubicación</strong>. Después
                  vuelve a comprobar.
                </span>
              </div>
            )}
            <div className="pwa-card__actions">
              <button
                type="button"
                className="btn btn--ghost btn--small"
                onClick={onRefreshWifi}
                disabled={refreshing}
              >
                <RefreshCw size={14} className={refreshing ? "spin" : ""} /> Comprobar Wi-Fi
              </button>
            </div>
          </article>

          <article className="pwa-card">
            <div className="pwa-card__head">
              <span className="pwa-card__icon">
                <Bell size={18} />
              </span>
              <div>
                <h3>Notificaciones</h3>
                <span className="pwa-card__eyebrow">Opcional</span>
              </div>
              <span
                className={`pwa-state ${
                  pwa.notificationPermission === "granted"
                    ? "is-ok"
                    : pwa.notificationPermission === "denied"
                      ? "is-warn"
                      : "is-neutral"
                }`}
              >
                {notificationLabel(pwa.notificationPermission)}
              </span>
            </div>
            <p>
              Avisa cuando termine un escaneo aunque la aplicación esté en segundo plano. Solo se
              muestra información del resultado local.
            </p>
            {pwa.notificationPermission === "default" && (
              <div className="pwa-card__actions">
                <button
                  type="button"
                  className="btn btn--ghost btn--small"
                  onClick={() => void handleNotifications()}
                >
                  <Bell size={14} /> Activar notificaciones
                </button>
              </div>
            )}
            {pwa.notificationPermission === "denied" && (
              <div className="pwa-inline-note">
                <AlertTriangle size={15} />
                <span>
                  Las notificaciones están bloqueadas para este sitio. Actívalas desde el candado
                  de la barra de direcciones o la configuración de Edge.
                </span>
              </div>
            )}
            {notificationNote && <div className="pwa-inline-note">{notificationNote}</div>}
          </article>

          <article className="pwa-card pwa-card--wide">
            <div className="pwa-card__head">
              <span className="pwa-card__icon">
                <Database size={18} />
              </span>
              <div>
                <h3>Almacenamiento local</h3>
                <span className="pwa-card__eyebrow">Caché de la PWA</span>
              </div>
              <span className="pwa-state is-neutral">
                {pwa.storagePersisted === null
                  ? "Sin comprobar"
                  : pwa.storagePersisted
                    ? "Persistente"
                    : "Estándar"}
              </span>
            </div>
            <p>
              La interfaz se guarda en caché para abrirse al instante y tolerar cortes breves del
              servicio local. El historial, los dispositivos y las mediciones viven en SQLite en
              este equipo; las claves Wi-Fi y del router nunca se guardan.
            </p>
            {pwa.storagePersisted !== true && (
              <div className="pwa-card__actions">
                <button
                  type="button"
                  className="btn btn--ghost btn--small"
                  onClick={() => void handleStorage()}
                >
                  <Database size={14} /> Solicitar almacenamiento persistente
                </button>
              </div>
            )}
            {storageNote && <div className="pwa-inline-note">{storageNote}</div>}
          </article>
        </div>

        <footer className="pwa-panel__foot">
          <span>Puedes revisar estos permisos cuando quieras desde el botón de la barra superior.</span>
          <button type="button" className="btn btn--ghost" onClick={onClose}>
            {pwa.networkConsent ? "Cerrar" : "Ahora no"}
          </button>
        </footer>
      </section>
    </div>
  );
}
