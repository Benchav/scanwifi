import { AlertTriangle, Gauge, History, Info, Zap } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { DeviceDrawer } from "./components/DeviceDrawer";
import { DeviceTable } from "./components/DeviceTable";
import { DevicesView } from "./components/DevicesView";
import { ExitDialog } from "./components/ExitDialog";
import { HistoryView } from "./components/HistoryView";
import { KpiCards } from "./components/KpiCards";
import { NetworkCard } from "./components/NetworkCard";
import { PwaOnboarding } from "./components/PwaOnboarding";
import { ScanHero, type ScanMode } from "./components/ScanHero";
import { ServiceOfflineScreen } from "./components/ServiceOfflineScreen";
import { SettingsView } from "./components/SettingsView";
import { Sidebar } from "./components/Sidebar";
import { SpeedTestCard } from "./components/SpeedTestCard";
import { ToastHost } from "./components/ToastHost";
import { Topbar } from "./components/Topbar";
import { TrafficCard } from "./components/TrafficCard";
import { ValidationPanel } from "./components/ValidationPanel";
import { VideoQualityView } from "./components/VideoQualityView";
import { WifiView } from "./components/WifiView";
import { useAppLifecycle } from "./hooks/useAppLifecycle";
import { useDashboard } from "./hooks/useDashboard";
import { usePwa } from "./hooks/usePwa";
import type { SpeedTestHistory, ViewKey } from "./types";
import { formatDateTime, formatMbps } from "./utils";

const VIEW_KEYS: ViewKey[] = [
  "resumen",
  "dispositivos",
  "wifi",
  "velocidad",
  "video",
  "historial",
  "ajustes",
];

function initialViewFromUrl(): ViewKey {
  const candidate = new URLSearchParams(window.location.search).get("view");
  if (candidate && (VIEW_KEYS as string[]).includes(candidate)) {
    return candidate as ViewKey;
  }
  return "resumen";
}

function ClosedScreen() {
  return (
    <div className="exit-closed">
      <img src="/icons/icon-192.png" alt="" className="exit-closed__logo" />
      <h1>Scan WiFi JoshBen se cerró</h1>
      <p>
        El servicio local y los procesos de la aplicación se detuvieron. Ya puedes cerrar esta
        ventana.
      </p>
    </div>
  );
}

function LoadingScreen() {
  return (
    <div className="loading-screen">
      <div className="loading-radar">
        <span />
        <span />
        <span />
      </div>
      <strong>Scan WiFi JoshBen</strong>
      <p>Preparando el centro de control de red...</p>
    </div>
  );
}

function SpeedInsights({ history }: { history: SpeedTestHistory }) {
  const latest = history.latest;
  const previous = history.history[1];
  const delta =
    latest && previous ? ((latest.download_mbps - previous.download_mbps) / previous.download_mbps) * 100 : null;
  const recent = [...history.history].slice(0, 12).reverse();
  const maxSpeed = Math.max(10, ...recent.flatMap((item) => [item.download_mbps, item.upload_mbps]));
  return (
    <div className="view-stack">
      <div className="split-grid">
        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Lectura del resultado</span>
              <h3>Calidad de la conexión</h3>
            </div>
            <Zap size={18} />
          </div>
          <div className="quality-list">
            <div>
              <span>Bajada</span>
              <strong>{formatMbps(latest?.download_mbps)} Mbps</strong>
              {delta !== null && (
                <em className={delta >= 0 ? "is-green" : "is-red"}>
                  {delta >= 0 ? "+" : ""}
                  {delta.toFixed(1)}% vs. test anterior
                </em>
              )}
            </div>
            <div>
              <span>Subida</span>
              <strong>{formatMbps(latest?.upload_mbps)} Mbps</strong>
              <em>Ideal para videollamadas, respaldo y streaming.</em>
            </div>
            <div>
              <span>Latencia</span>
              <strong>{latest ? `${Math.round(latest.ping_ms)} ms` : "—"}</strong>
              <em>Menos de 50 ms es excelente para juegos y VoIP.</em>
            </div>
            <div>
              <span>Jitter</span>
              <strong>{latest ? `${latest.jitter_ms.toFixed(0)} ms` : "—"}</strong>
              <em>Variación de latencia; menor es más estable.</em>
            </div>
            <div>
              <span>Pérdida de paquetes</span>
              <strong>
                {latest?.packet_loss_percent !== null &&
                latest?.packet_loss_percent !== undefined
                  ? `${latest.packet_loss_percent.toFixed(1)}%`
                  : "—"}
              </strong>
              <em>Ookla CLI puede reportarla; el fallback puede no tenerla.</em>
            </div>
            <div>
              <span>Latencia bajo carga</span>
              <strong>
                {latest?.loaded_latency_ms !== null &&
                latest?.loaded_latency_ms !== undefined
                  ? `${latest.loaded_latency_ms.toFixed(0)} ms`
                  : "—"}
              </strong>
              <em>Latencia mientras se transfieren datos; mide la calidad real.</em>
            </div>
            <div>
              <span>Datos usados</span>
              <strong>
                {latest?.data_used_mb !== null && latest?.data_used_mb !== undefined
                  ? `${latest.data_used_mb.toFixed(1)} MB`
                  : "—"}
              </strong>
              <em>Consumo aproximado del test.</em>
            </div>
          </div>
        </article>

        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="panel__eyebrow">Metodología</span>
              <h3>Transparencia de medición</h3>
            </div>
            <Info size={18} />
          </div>
          <div className="method-list">
            <div>
              <Gauge size={16} />
              <p>
                Servidor elegido por menor distancia entre los 20 más cercanos de Speedtest.net
                (Ookla).
              </p>
            </div>
            <div>
              <Zap size={16} />
              <p>
                Bajada: 4 flujos paralelos durante 7 segundos. Subida: 3 flujos paralelos de 1 MB.
              </p>
            </div>
            <div>
              <AlertTriangle size={16} />
              <p>
                El test consume datos. Cierra descargas o streaming para obtener una lectura más
                representativa.
              </p>
            </div>
          </div>
          <div className="panel__footnote">
            Resultado guardado automáticamente en el historial local. Proveedor:{" "}
            {latest?.isp ?? "no detectado"}.
          </div>
        </article>
      </div>

      <article className="panel">
        <div className="panel__header">
          <div>
            <span className="panel__eyebrow">Evolución</span>
            <h3>Historial reciente de velocidad</h3>
          </div>
          <span className="badge badge--gateway">
            <History size={13} /> {history.history.length} tests
          </span>
        </div>
        {recent.length === 0 ? (
          <div className="empty-state empty-state--small">
            <History size={24} />
            <strong>Sin mediciones todavía</strong>
            <span>Pulsa Repetir test para crear la primera muestra.</span>
          </div>
        ) : (
          <>
            <div className="speed-history-chart speed-history-chart--wide">
              {recent.map((test) => (
                <div className="speed-history-item" key={`${test.id}-${test.tested_at}`}>
                  <div className="speed-history-item__bars">
                    <span
                      className="speed-history-item__bar speed-history-item__bar--down"
                      style={{ height: `${Math.max(3, (test.download_mbps / maxSpeed) * 100)}%` }}
                      title={`${formatMbps(test.download_mbps)} Mbps bajada`}
                    />
                    <span
                      className="speed-history-item__bar speed-history-item__bar--up"
                      style={{ height: `${Math.max(3, (test.upload_mbps / maxSpeed) * 100)}%` }}
                      title={`${formatMbps(test.upload_mbps)} Mbps subida`}
                    />
                  </div>
                  <span>{formatDateTime(test.tested_at).slice(0, 6)}</span>
                </div>
              ))}
            </div>
            <div className="chart-legend">
              <span>Bajada</span>
              <span>Subida</span>
            </div>
            <div className="speed-history-table">
              {history.history.slice(0, 5).map((test) => (
                <div key={`${test.id}-row`}>
                  <span>{formatDateTime(test.tested_at)}</span>
                  <strong>{formatMbps(test.download_mbps)} Mbps</strong>
                  <span>{formatMbps(test.upload_mbps)} Mbps</span>
                  <em>{test.isp ?? "—"}</em>
                </div>
              ))}
            </div>
          </>
        )}
      </article>
    </div>
  );
}

export default function App() {
  const dashboard = useDashboard();
  const pwa = usePwa();
  const lifecycle = useAppLifecycle();
  const [view, setView] = useState<ViewKey>(initialViewFromUrl);
  const [mode, setMode] = useState<ScanMode>("completo");
  const [selectedIdentifier, setSelectedIdentifier] = useState<string | null>(null);
  const [showValidation, setShowValidation] = useState(false);
  const [showExitConfirm, setShowExitConfirm] = useState(false);
  const [pendingScan, setPendingScan] = useState<ScanMode | null>(null);

  const selectedDevice = useMemo(() => {
    if (!selectedIdentifier || !dashboard.report) return null;
    return (
      dashboard.report.devices.find(
        (device) => device.mac === selectedIdentifier || device.ip === selectedIdentifier,
      ) ?? null
    );
  }, [dashboard.report, selectedIdentifier]);

  const scanRunning =
    dashboard.scanProgress.status === "running" || dashboard.scanProgress.status === "queued";
  const speedRunning =
    dashboard.speedProgress.status === "running" || dashboard.speedProgress.status === "queued";
  const videoRunning =
    dashboard.videoProgress.status === "running" || dashboard.videoProgress.status === "queued";
  const busy = scanRunning || speedRunning || videoRunning;

  useEffect(() => {
    if (view === "wifi") {
      void dashboard.refreshWifi();
    }
  }, [view, dashboard.refreshWifi]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (view === "resumen") {
      params.delete("view");
    } else {
      params.set("view", view);
    }
    const query = params.toString();
    const target = `${window.location.pathname}${query ? `?${query}` : ""}`;
    if (`${window.location.pathname}${window.location.search}` !== target) {
      window.history.replaceState(null, "", target);
    }
  }, [view]);

  const { closeOnboarding, grantNetworkConsent, openOnboarding, requestInstall } = pwa;

  const handleScan = () => {
    if (!pwa.networkConsent) {
      setPendingScan(mode);
      openOnboarding("network");
      return;
    }
    setView("resumen");
    void dashboard.startScan(mode);
  };

  const handleCloseOnboarding = useCallback(() => {
    setPendingScan(null);
    closeOnboarding();
  }, [closeOnboarding]);

  const handleGrantNetwork = useCallback(() => {
    grantNetworkConsent();
    if (pendingScan) {
      const nextMode = pendingScan;
      setPendingScan(null);
      closeOnboarding();
      setView("resumen");
      void dashboard.startScan(nextMode);
    }
  }, [closeOnboarding, dashboard.startScan, grantNetworkConsent, pendingScan]);

  const handleInstallApp = useCallback(() => {
    void requestInstall().then((outcome) => {
      if (outcome !== "accepted") {
        openOnboarding("install");
      }
    });
  }, [openOnboarding, requestInstall]);

  const handleCancelExit = useCallback(() => setShowExitConfirm(false), []);

  const handleConfirmExit = useCallback(() => {
    void lifecycle.requestExit().catch((error: unknown) => {
      setShowExitConfirm(false);
      dashboard.pushToast(
        "error",
        "No se pudo cerrar la aplicación",
        error instanceof Error ? error.message : "Inténtalo de nuevo.",
      );
    });
  }, [dashboard.pushToast, lifecycle.requestExit]);

  const handleOpenScan = async (scanId: string) => {
    const report = await dashboard.openScan(scanId);
    if (report) {
      setView("resumen");
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  if (lifecycle.closed) {
    return <ClosedScreen />;
  }

  if (lifecycle.backendOnline === false && !lifecycle.exiting) {
    return <ServiceOfflineScreen />;
  }

  if (lifecycle.backendOnline === null || dashboard.loading) {
    return <LoadingScreen />;
  }

  return (
    <div className="app-shell">
      <Sidebar
        active={view}
        onChange={setView}
        network={dashboard.network}
        busy={busy}
      />

      <div className="app-main">
        <Topbar
          view={view}
          refreshing={dashboard.refreshing}
          scanning={scanRunning}
          busy={busy}
          canInstall={pwa.canInstall}
          installingApp={pwa.installing}
          canExit={lifecycle.canExit}
          exitingApp={lifecycle.exiting}
          onRefresh={() => void dashboard.refreshAll(true)}
          onScan={handleScan}
          onInstallApp={handleInstallApp}
          onOpenAppInfo={() => openOnboarding("permissions")}
          onExitApp={() => setShowExitConfirm(true)}
        />

        <main className="content">
          {view === "resumen" && (
            <div className="view-stack">
              <ScanHero
                report={dashboard.report}
                mode={mode}
                onModeChange={setMode}
                progress={dashboard.scanProgress}
                busy={busy}
                onScan={handleScan}
                onCancel={() => void dashboard.cancelScan()}
              />
              <KpiCards
                report={dashboard.report}
                speed={dashboard.speedHistory.latest}
                wifi={dashboard.network?.wifi ?? null}
                traffic={dashboard.traffic}
              />
              <div className="dashboard-grid">
                <NetworkCard
                  network={dashboard.network}
                  lookingUpPublic={dashboard.lookingUpPublic}
                  onLookupPublic={() => void dashboard.lookupPublicInfo()}
                />
                <SpeedTestCard
                  latest={dashboard.speedHistory.latest}
                  progress={dashboard.speedProgress}
                  disabled={busy}
                  onStart={() => void dashboard.startSpeedTest()}
                  onCancel={() => void dashboard.cancelSpeedTest()}
                  compact
                />
                <TrafficCard traffic={dashboard.traffic} />
              </div>
              <DeviceTable
                devices={dashboard.report?.devices ?? []}
                onSelect={(device) => setSelectedIdentifier(device.mac ?? device.ip)}
                compact
              />
            </div>
          )}

          {view === "dispositivos" && (
            <DevicesView
              report={dashboard.report}
              busyAction={dashboard.busyAction}
              onSelect={setSelectedIdentifier}
              onCreateBaseline={() => void dashboard.createBaseline()}
              onOpenValidation={() => setShowValidation(true)}
            />
          )}

          {view === "wifi" && (
            <WifiView
              network={dashboard.network}
              refreshing={dashboard.refreshing}
              onRefresh={() => void dashboard.refreshWifi()}
            />
          )}

          {view === "velocidad" && (
            <div className="view-stack">
              <SpeedTestCard
                latest={dashboard.speedHistory.latest}
                progress={dashboard.speedProgress}
                disabled={busy}
                onStart={() => void dashboard.startSpeedTest()}
                onCancel={() => void dashboard.cancelSpeedTest()}
              />
              <SpeedInsights history={dashboard.speedHistory} />
            </div>
          )}

          {view === "video" && (
            <VideoQualityView
              latest={dashboard.videoHistory.latest}
              history={dashboard.videoHistory.history}
              progress={dashboard.videoProgress}
              disabled={busy && !videoRunning}
              onStart={() => void dashboard.startVideoTest()}
              onCancel={() => void dashboard.cancelVideoTest()}
            />
          )}

          {view === "historial" && (
            <HistoryView
              scans={dashboard.scans}
              speedHistory={dashboard.speedHistory}
              onOpenScan={(scanId) => void handleOpenScan(scanId)}
            />
          )}

          {view === "ajustes" && (
            <SettingsView
              report={dashboard.report}
              routerStatus={dashboard.routerStatus}
              busyAction={dashboard.busyAction}
              onUpdateOui={() => void dashboard.updateOui()}
              onCreateBaseline={() => void dashboard.createBaseline()}
              onRefreshRouter={dashboard.refreshRouter}
              onConfigureRouter={dashboard.configureRouter}
              onLogoutRouter={dashboard.logoutRouter}
              onImportRouterClients={dashboard.importRouterClients}
              onInstallOokla={dashboard.installOoklaCli}
            />
          )}
        </main>

        <footer className="app-footer">
          <span>Scan WiFi JoshBen · Auditoría local de red</span>
          <span>
            {dashboard.network?.isp ?? "Proveedor no detectado"} ·{" "}
            {dashboard.network?.wifi.band ?? "Interfaz activa"}
          </span>
        </footer>
      </div>

      <DeviceDrawer
        device={selectedDevice}
        busyAction={dashboard.busyAction}
        routerStatus={dashboard.routerStatus}
        identities={dashboard.identities}
        onClose={() => setSelectedIdentifier(null)}
        onAuthorize={(identifier, alias, linkToMac) =>
          void dashboard.authorizeDevice(identifier, alias, linkToMac)
        }
        onSaveAlias={(identifier, alias) => void dashboard.saveDeviceAlias(identifier, alias)}
        onResolveName={(identifier) => void dashboard.resolveDeviceName(identifier)}
        onBlock={(identifier) => void dashboard.blockDevice(identifier)}
        onBlockRouter={(identifier, mac) => void dashboard.blockRouter(identifier, mac)}
        onUnblockRouter={(identifier, mac) => void dashboard.unblockRouter(identifier, mac)}
        onRemove={(identifier) => {
          void dashboard.removeDevice(identifier);
          setSelectedIdentifier(null);
        }}
      />
      {showValidation && (
        <ValidationPanel
          onClose={() => setShowValidation(false)}
          onSaveAlias={async (identifier, alias) => {
            await dashboard.saveDeviceAlias(identifier, alias);
          }}
        />
      )}
      {pwa.onboardingOpen && (
        <PwaOnboarding
          pwa={pwa}
          wifi={dashboard.network?.wifi ?? null}
          refreshing={dashboard.refreshing}
          pendingScan={pendingScan !== null}
          onClose={handleCloseOnboarding}
          onGrantNetwork={handleGrantNetwork}
          onRefreshWifi={() => void dashboard.refreshWifi()}
        />
      )}
      {showExitConfirm && (
        <ExitDialog
          exiting={lifecycle.exiting}
          onCancel={handleCancelExit}
          onConfirm={handleConfirmExit}
        />
      )}
      <ToastHost toasts={dashboard.toasts} onDismiss={dashboard.dismissToast} />
    </div>
  );
}
