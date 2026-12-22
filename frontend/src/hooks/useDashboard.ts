import { useCallback, useEffect, useRef, useState } from "react";
import { api, subscribeToJob } from "../api";
import type {
  IdentitySummary,
  JobEvent,
  JobView,
  NetworkOverview,
  RouterClient,
  RouterStatus,
  ScanReport,
  ScanRunSummary,
  SpeedTestHistory,
  ToastMessage,
  TrafficSample,
  VideoTestHistory,
} from "../types";
import { errorMessage as getErrorMessage } from "../utils";

type ScanMode = "rapido" | "completo" | "profundo";

interface JobProgress {
  status: JobView["status"];
  progress: number;
  message: string;
}

const IDLE_PROGRESS: JobProgress = { status: "completed", progress: 0, message: "" };

export function useDashboard() {
  const [network, setNetwork] = useState<NetworkOverview | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [scans, setScans] = useState<ScanRunSummary[]>([]);
  const [speedHistory, setSpeedHistory] = useState<SpeedTestHistory>({
    latest: null,
    history: [],
  });
  const [videoHistory, setVideoHistory] = useState<VideoTestHistory>({
    latest: null,
    history: [],
  });
  const [routerStatus, setRouterStatus] = useState<RouterStatus | null>(null);
  const [identities, setIdentities] = useState<IdentitySummary[]>([]);
  const [traffic, setTraffic] = useState<TrafficSample | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lookingUpPublic, setLookingUpPublic] = useState(false);
  const [scanJob, setScanJob] = useState<JobView | null>(null);
  const [scanProgress, setScanProgress] = useState<JobProgress>(IDLE_PROGRESS);
  const [speedJob, setSpeedJob] = useState<JobView | null>(null);
  const [speedProgress, setSpeedProgress] = useState<JobProgress>(IDLE_PROGRESS);
  const [videoJob, setVideoJob] = useState<JobView | null>(null);
  const [videoProgress, setVideoProgress] = useState<JobProgress>(IDLE_PROGRESS);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const toastCounter = useRef(0);
  const scanFinishedRef = useRef(false);
  const speedFinishedRef = useRef(false);
  const videoFinishedRef = useRef(false);
  const scanCleanupRef = useRef<(() => void) | null>(null);
  const speedCleanupRef = useRef<(() => void) | null>(null);
  const videoCleanupRef = useRef<(() => void) | null>(null);

  const cleanupScanJob = useCallback(() => {
    scanCleanupRef.current?.();
    scanCleanupRef.current = null;
  }, []);

  const cleanupSpeedJob = useCallback(() => {
    speedCleanupRef.current?.();
    speedCleanupRef.current = null;
  }, []);

  const cleanupVideoJob = useCallback(() => {
    videoCleanupRef.current?.();
    videoCleanupRef.current = null;
  }, []);

  useEffect(
    () => () => {
      scanCleanupRef.current?.();
      speedCleanupRef.current?.();
      videoCleanupRef.current?.();
    },
    [],
  );

  const pushToast = useCallback(
    (kind: ToastMessage["kind"], title: string, message?: string) => {
      toastCounter.current += 1;
      const toast: ToastMessage = {
        id: toastCounter.current,
        kind,
        title,
        message,
      };
      setToasts((current) => [...current.slice(-3), toast]);
      window.setTimeout(() => {
        setToasts((current) => current.filter((item) => item.id !== toast.id));
      }, 5200);
    },
    [],
  );

  const dismissToast = useCallback((id: number) => {
    setToasts((current) => current.filter((item) => item.id !== id));
  }, []);

  const refreshReport = useCallback(async () => {
    const latest = await api.latestScan();
    setReport(latest);
    return latest;
  }, []);

  const refreshScans = useCallback(async () => {
    const items = await api.scans(40);
    setScans(items);
    return items;
  }, []);

  const refreshSpeedHistory = useCallback(async () => {
    const history = await api.speedTestHistory(30);
    setSpeedHistory(history);
    return history;
  }, []);

  const refreshVideoHistory = useCallback(async () => {
    const history = await api.videoTestHistory(30);
    setVideoHistory(history);
    return history;
  }, []);

  const refreshNetwork = useCallback(async () => {
    const value = await api.network();
    setNetwork(value);
    return value;
  }, []);

  const lookupPublicInfo = useCallback(async () => {
    setLookingUpPublic(true);
    try {
      const value = await api.network(true);
      setNetwork(value);
      if (!value.public_ip) {
        pushToast(
          "info",
          "IP pública no disponible",
          "El servicio externo de Speedtest.net no respondió.",
        );
      }
    } catch (error) {
      pushToast(
        "error",
        "No se pudo consultar la IP pública",
        getErrorMessage(error),
      );
    } finally {
      setLookingUpPublic(false);
    }
  }, [pushToast]);

  const refreshIdentities = useCallback(async () => {
    const value = await api.identities();
    setIdentities(value);
    return value;
  }, []);

  const refreshAll = useCallback(
    async (showSpinner = false) => {
      if (showSpinner) setRefreshing(true);
      try {
        const results = await Promise.allSettled([
          refreshNetwork(),
          refreshReport(),
          refreshScans(),
          refreshSpeedHistory(),
          refreshVideoHistory(),
          refreshIdentities(),
        ]);
        const rejected = results.find((item) => item.status === "rejected");
        if (rejected && rejected.status === "rejected") {
          pushToast("error", "No se pudo actualizar el panel", getErrorMessage(rejected.reason));
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [
      pushToast,
      refreshIdentities,
      refreshNetwork,
      refreshReport,
      refreshScans,
      refreshSpeedHistory,
      refreshVideoHistory,
    ],
  );

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      try {
        const sample = await api.traffic();
        if (!cancelled) setTraffic(sample);
      } catch {
        // Traffic is a best-effort live indicator.
      }
    };
    void poll();
    const timer = window.setInterval(() => void poll(), 2000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

  const finishScan = useCallback(async () => {
    cleanupScanJob();
    if (scanFinishedRef.current) return;
    scanFinishedRef.current = true;
    try {
      const [latest] = await Promise.all([refreshReport(), refreshScans(), refreshNetwork()]);
      setReport(latest);
      const message = `${latest?.total_devices ?? 0} dispositivos detectados.`;
      pushToast("success", "Escaneo completado", message);
      if (
        typeof Notification !== "undefined" &&
        Notification.permission === "granted" &&
        !document.hasFocus()
      ) {
        try {
          new Notification("Scan WiFi JoshBen", {
            body: `Escaneo completado. ${message}`,
            icon: "/icons/icon-192.png",
            badge: "/icons/icon-192.png",
            tag: "scanwifi-scan-complete",
          });
        } catch {
          // Some browsers block notifications from non-installed contexts.
        }
      }
    } catch (error) {
      pushToast("error", "Escaneo finalizado con avisos", getErrorMessage(error));
    }
  }, [cleanupScanJob, pushToast, refreshNetwork, refreshReport, refreshScans]);

  const finishSpeedTest = useCallback(async () => {
    cleanupSpeedJob();
    if (speedFinishedRef.current) return;
    speedFinishedRef.current = true;
    try {
      const [history] = await Promise.all([refreshSpeedHistory(), refreshNetwork()]);
      const latest = history.latest;
      pushToast(
        "success",
        "Test de velocidad completado",
        latest
          ? `${latest.download_mbps.toFixed(1)} Mbps bajada · ${latest.upload_mbps.toFixed(1)} Mbps subida`
          : undefined,
      );
    } catch (error) {
      pushToast("error", "Test finalizado con avisos", getErrorMessage(error));
    }
  }, [cleanupSpeedJob, pushToast, refreshNetwork, refreshSpeedHistory]);

  const finishVideoTest = useCallback(async () => {
    cleanupVideoJob();
    if (videoFinishedRef.current) return;
    videoFinishedRef.current = true;
    try {
      const [history] = await Promise.all([refreshVideoHistory(), refreshNetwork()]);
      const latest = history.latest;
      pushToast(
        "success",
        "Prueba de calidad de video completada",
        latest
          ? `${latest.max_quality} · ${latest.sustained_download_mbps.toFixed(1)} Mbps sostenidos`
          : undefined,
      );
    } catch (error) {
      pushToast("error", "Prueba de video finalizada con avisos", getErrorMessage(error));
    }
  }, [cleanupVideoJob, pushToast, refreshNetwork, refreshVideoHistory]);

  const pollJob = useCallback(
    async (jobId: string, kind: "scan" | "speedtest" | "video-test") => {
      try {
        const job =
          kind === "scan"
            ? await api.scanJob(jobId)
            : kind === "speedtest"
              ? await api.speedTestJob(jobId)
              : await api.videoTestJob(jobId);
        if (kind === "scan") {
          setScanJob(job);
          setScanProgress({ status: job.status, progress: job.progress, message: job.message });
        } else if (kind === "speedtest") {
          setSpeedJob(job);
          setSpeedProgress({ status: job.status, progress: job.progress, message: job.message });
        } else {
          setVideoJob(job);
          setVideoProgress({ status: job.status, progress: job.progress, message: job.message });
        }
        if (job.status === "completed") {
          if (kind === "scan") await finishScan();
          else if (kind === "speedtest") await finishSpeedTest();
          else await finishVideoTest();
        } else if (job.status === "failed") {
          if (kind === "scan") {
            scanFinishedRef.current = true;
            cleanupScanJob();
          } else if (kind === "speedtest") {
            speedFinishedRef.current = true;
            cleanupSpeedJob();
          } else {
            videoFinishedRef.current = true;
            cleanupVideoJob();
          }
          pushToast("error", job.message, job.error ?? undefined);
        } else if (job.status === "cancelled") {
          if (kind === "scan") {
            scanFinishedRef.current = true;
            cleanupScanJob();
          } else if (kind === "speedtest") {
            speedFinishedRef.current = true;
            cleanupSpeedJob();
          } else {
            videoFinishedRef.current = true;
            cleanupVideoJob();
          }
        }
      } catch (error) {
        pushToast("error", "No se pudo consultar el trabajo", getErrorMessage(error));
      }
    },
    [
      cleanupScanJob,
      cleanupSpeedJob,
      cleanupVideoJob,
      finishScan,
      finishSpeedTest,
      finishVideoTest,
      pushToast,
    ],
  );

  const startScan = useCallback(
    async (mode: ScanMode) => {
      if (
        scanProgress.status === "running" ||
        scanProgress.status === "queued" ||
        speedProgress.status === "running" ||
        speedProgress.status === "queued" ||
        videoProgress.status === "running" ||
        videoProgress.status === "queued"
      ) {
        return;
      }
      cleanupScanJob();
      scanFinishedRef.current = false;
      setScanProgress({ status: "queued", progress: 0, message: "Enviando escaneo..." });
      try {
        const { job_id } = await api.startScan({ mode });
        const initial: JobView = {
          job_id,
          kind: "scan",
          status: "queued",
          progress: 0,
          message: "En cola",
          error: null,
          started_at: null,
          completed_at: null,
        };
        setScanJob(initial);
        let lastEventAt = Date.now();
        const unsubscribe = subscribeToJob(
          job_id,
          "scan",
          (event: JobEvent) => {
            lastEventAt = Date.now();
            setScanProgress({
              status: event.status,
              progress: event.progress,
              message: event.message,
            });
            if (event.status === "completed") {
              void finishScan();
            } else if (event.status === "failed" || event.status === "cancelled") {
              scanFinishedRef.current = true;
              cleanupScanJob();
              if (event.status === "failed") {
                pushToast("error", event.message, event.error ?? undefined);
              }
            }
          },
          () => {
            // The polling fallback below keeps the UI correct when SSE is unavailable.
          },
        );
        let timer = 0;
        scanCleanupRef.current = () => {
          unsubscribe();
          if (timer) window.clearInterval(timer);
        };
        timer = window.setInterval(() => {
          if (scanFinishedRef.current) {
            window.clearInterval(timer);
            return;
          }
          if (Date.now() - lastEventAt > 2500) {
            void pollJob(job_id, "scan");
          }
        }, 3000);
        window.setTimeout(() => window.clearInterval(timer), 10 * 60_000);
      } catch (error) {
        const message = getErrorMessage(error);
        setScanProgress({ status: "failed", progress: 0, message });
        pushToast("error", "No se pudo iniciar el escaneo", message);
      }
    },
    [
      cleanupScanJob,
      finishScan,
      pollJob,
      pushToast,
      scanProgress.status,
      speedProgress.status,
      videoProgress.status,
    ],
  );

  const startSpeedTest = useCallback(async () => {
    if (
      scanProgress.status === "running" ||
      scanProgress.status === "queued" ||
      speedProgress.status === "running" ||
      speedProgress.status === "queued" ||
      videoProgress.status === "running" ||
      videoProgress.status === "queued"
    ) {
      return;
    }
    cleanupSpeedJob();
    speedFinishedRef.current = false;
    setSpeedProgress({ status: "queued", progress: 0, message: "Iniciando test de velocidad..." });
    try {
      const { job_id } = await api.startSpeedTest();
      const initial: JobView = {
        job_id,
        kind: "speedtest",
        status: "queued",
        progress: 0,
        message: "En cola",
        error: null,
        started_at: null,
        completed_at: null,
      };
      setSpeedJob(initial);
      let lastEventAt = Date.now();
      const unsubscribe = subscribeToJob(
        job_id,
        "speedtest",
        (event: JobEvent) => {
          lastEventAt = Date.now();
          setSpeedProgress({
            status: event.status,
            progress: event.progress,
            message: event.message,
          });
          if (event.status === "completed") {
            void finishSpeedTest();
          } else if (event.status === "failed" || event.status === "cancelled") {
            speedFinishedRef.current = true;
            cleanupSpeedJob();
            if (event.status === "failed") {
              pushToast("error", event.message, event.error ?? undefined);
            }
          }
        },
        () => {
          // Polling fallback below.
        },
      );
      let timer = 0;
      speedCleanupRef.current = () => {
        unsubscribe();
        if (timer) window.clearInterval(timer);
      };
      timer = window.setInterval(() => {
        if (speedFinishedRef.current) {
          window.clearInterval(timer);
          return;
        }
        if (Date.now() - lastEventAt > 2500) {
          void pollJob(job_id, "speedtest");
        }
      }, 3000);
      window.setTimeout(() => window.clearInterval(timer), 5 * 60_000);
    } catch (error) {
      const message = getErrorMessage(error);
      setSpeedProgress({ status: "failed", progress: 0, message });
      pushToast("error", "No se pudo iniciar el test", message);
    }
  }, [
    cleanupSpeedJob,
    finishSpeedTest,
    pollJob,
    pushToast,
    scanProgress.status,
    speedProgress.status,
    videoProgress.status,
  ]);

  const startVideoTest = useCallback(async () => {
    if (
      scanProgress.status === "running" ||
      scanProgress.status === "queued" ||
      speedProgress.status === "running" ||
      speedProgress.status === "queued" ||
      videoProgress.status === "running" ||
      videoProgress.status === "queued"
    ) {
      return;
    }
    cleanupVideoJob();
    videoFinishedRef.current = false;
    setVideoProgress({
      status: "queued",
      progress: 0,
      message: "Iniciando prueba de calidad de video...",
    });
    try {
      const { job_id } = await api.startVideoTest();
      const initial: JobView = {
        job_id,
        kind: "video-test",
        status: "queued",
        progress: 0,
        message: "En cola",
        error: null,
        started_at: null,
        completed_at: null,
      };
      setVideoJob(initial);
      let lastEventAt = Date.now();
      const unsubscribe = subscribeToJob(
        job_id,
        "video-test",
        (event: JobEvent) => {
          lastEventAt = Date.now();
          setVideoProgress({
            status: event.status,
            progress: event.progress,
            message: event.message,
          });
          if (event.status === "completed") {
            void finishVideoTest();
          } else if (event.status === "failed" || event.status === "cancelled") {
            videoFinishedRef.current = true;
            cleanupVideoJob();
            if (event.status === "failed") {
              pushToast("error", event.message, event.error ?? undefined);
            }
          }
        },
        () => {
          // Polling fallback below.
        },
      );
      let timer = 0;
      videoCleanupRef.current = () => {
        unsubscribe();
        if (timer) window.clearInterval(timer);
      };
      timer = window.setInterval(() => {
        if (videoFinishedRef.current) {
          window.clearInterval(timer);
          return;
        }
        if (Date.now() - lastEventAt > 2500) {
          void pollJob(job_id, "video-test");
        }
      }, 3000);
      window.setTimeout(() => window.clearInterval(timer), 5 * 60_000);
    } catch (error) {
      const message = getErrorMessage(error);
      setVideoProgress({ status: "failed", progress: 0, message });
      pushToast("error", "No se pudo iniciar la prueba de video", message);
    }
  }, [
    cleanupVideoJob,
    finishVideoTest,
    pollJob,
    pushToast,
    scanProgress.status,
    speedProgress.status,
    videoProgress.status,
  ]);

  const cancelScan = useCallback(async () => {
    if (!scanJob) return;
    try {
      await api.cancelScan(scanJob.job_id);
      pushToast("info", "Escaneo cancelado");
    } catch (error) {
      pushToast("error", "No se pudo cancelar el escaneo", getErrorMessage(error));
    }
  }, [pushToast, scanJob]);

  const cancelSpeedTest = useCallback(async () => {
    if (!speedJob) return;
    try {
      await api.cancelSpeedTest(speedJob.job_id);
      pushToast("info", "Test de velocidad cancelado");
    } catch (error) {
      pushToast("error", "No se pudo cancelar el test", getErrorMessage(error));
    }
  }, [pushToast, speedJob]);

  const cancelVideoTest = useCallback(async () => {
    if (!videoJob) return;
    try {
      await api.cancelVideoTest(videoJob.job_id);
      pushToast("info", "Prueba de video cancelada");
    } catch (error) {
      pushToast("error", "No se pudo cancelar la prueba de video", getErrorMessage(error));
    }
  }, [pushToast, videoJob]);

  const applyReportAction = useCallback(
    async (action: string, actionFn: () => Promise<{ message: string; report: ScanReport | null }>) => {
      setBusyAction(action);
      try {
        const response = await actionFn();
        if (response.report) setReport(response.report);
        pushToast("success", response.message);
        await Promise.allSettled([refreshScans(), refreshIdentities()]);
      } catch (error) {
        pushToast("error", "La operación falló", getErrorMessage(error));
      } finally {
        setBusyAction(null);
      }
    },
    [pushToast, refreshIdentities, refreshScans],
  );

  const authorizeDevice = useCallback(
    (identifier: string, alias?: string, linkToMac?: string) =>
      applyReportAction(`trust:${identifier}`, () =>
        api.trustDevice(identifier, alias, true, linkToMac),
      ),
    [applyReportAction],
  );

  const saveDeviceAlias = useCallback(
    (identifier: string, alias: string) =>
      applyReportAction(`name:${identifier}`, () => api.saveDeviceAlias(identifier, alias)),
    [applyReportAction],
  );

  const resolveDeviceName = useCallback(
    (identifier: string) =>
      applyReportAction(`resolve:${identifier}`, () => api.resolveDeviceName(identifier)),
    [applyReportAction],
  );

  const blockDevice = useCallback(
    (identifier: string) =>
      applyReportAction(`block:${identifier}`, () => api.blockDevice(identifier)),
    [applyReportAction],
  );

  const removeDevice = useCallback(
    (identifier: string) =>
      applyReportAction(`remove:${identifier}`, () => api.removeDevice(identifier)),
    [applyReportAction],
  );

  const createBaseline = useCallback(
    () => applyReportAction("baseline", () => api.createBaseline(true)),
    [applyReportAction],
  );

  const refreshWifi = useCallback(async () => {
    setRefreshing(true);
    try {
      const wifi = await api.wifi(true);
      setNetwork((current) => (current ? { ...current, wifi } : current));
    } catch (error) {
      pushToast("error", "No se pudo actualizar Wi-Fi", getErrorMessage(error));
    } finally {
      setRefreshing(false);
    }
  }, [pushToast]);

  const openScan = useCallback(
    async (scanId: string) => {
      try {
        const value = await api.scanDetail(scanId);
        setReport(value);
        pushToast("info", "Reporte histórico cargado", `Escaneo ${value.scan_id}`);
        return value;
      } catch (error) {
        pushToast("error", "No se pudo cargar el escaneo", getErrorMessage(error));
        return null;
      }
    },
    [pushToast],
  );

  const updateOui = useCallback(async () => {
    setBusyAction("oui");
    try {
      const response = await api.updateOui();
      pushToast("success", "Catálogo OUI actualizado", `${response.prefixes} prefijos disponibles.`);
    } catch (error) {
      pushToast("error", "No se pudo actualizar el catálogo OUI", getErrorMessage(error));
    } finally {
      setBusyAction(null);
    }
  }, [pushToast]);

  const refreshRouter = useCallback(
    async (force = false) => {
      try {
        const status = await api.routerStatus(force);
        setRouterStatus(status);
        return status;
      } catch (error) {
        pushToast("error", "No se pudo consultar el router", getErrorMessage(error));
        return null;
      }
    },
    [pushToast],
  );

  useEffect(() => {
    void refreshRouter();
  }, [refreshRouter]);

  const installOoklaCli = useCallback(
    async (acceptLicense: boolean) => {
      setBusyAction("ookla");
      try {
        const result = await api.installOoklaCli(acceptLicense);
        pushToast("success", "CLI oficial de Ookla instalado", result.version);
        return result;
      } catch (error) {
        pushToast("error", "No se pudo instalar el CLI de Ookla", getErrorMessage(error));
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [pushToast],
  );

  const configureRouter = useCallback(
    async (username: string, password: string, provider?: string, baseUrl?: string) => {
      setBusyAction("router-config");
      try {
        const status = await api.configureRouter(username, password, provider, baseUrl);
        setRouterStatus(status);
        if (status.connected) {
          pushToast(
            "success",
            "Router conectado",
            `${status.clients.length} clientes reales obtenidos del router.`,
          );
          await refreshReport();
        } else if (status.session_active) {
          pushToast(
            "success",
            "Sesión iniciada en el router",
            status.error ?? "Sesión activa. El router no expuso una lista de clientes compatible.",
          );
        } else {
          pushToast(
            "info",
            "Router detectado",
            status.error ?? "El router no expuso la lista de clientes.",
          );
        }
        return status;
      } catch (error) {
        pushToast("error", "No se pudo conectar al router", getErrorMessage(error));
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [pushToast, refreshReport],
  );

  const logoutRouter = useCallback(async () => {
    setBusyAction("router-logout");
    try {
      const status = await api.logoutRouter();
      setRouterStatus(status);
      pushToast(
        "success",
        "Sesión del router cerrada",
        "Se borraron las credenciales y cookies de sesión de la memoria del servidor.",
      );
      return status;
    } catch (error) {
      pushToast("error", "No se pudo cerrar la sesión del router", getErrorMessage(error));
      return null;
    } finally {
      setBusyAction(null);
    }
  }, [pushToast]);

  const blockRouter = useCallback(
    async (identifier: string, mac: string) => {
      setBusyAction(`router:${identifier}`);
      try {
        const response = await api.blockInRouter(mac);
        if (response.report) setReport(response.report);
        pushToast("success", response.message);
        await Promise.allSettled([refreshRouter(true), refreshScans()]);
      } catch (error) {
        pushToast("error", "El router no confirmó el bloqueo", getErrorMessage(error));
      } finally {
        setBusyAction(null);
      }
    },
    [pushToast, refreshRouter, refreshScans],
  );

  const unblockRouter = useCallback(
    async (identifier: string, mac: string) => {
      setBusyAction(`router:${identifier}`);
      try {
        const response = await api.unblockInRouter(mac);
        if (response.report) setReport(response.report);
        pushToast("success", response.message);
        await Promise.allSettled([refreshRouter(true), refreshScans()]);
      } catch (error) {
        pushToast("error", "El router no confirmó el desbloqueo", getErrorMessage(error));
      } finally {
        setBusyAction(null);
      }
    },
    [pushToast, refreshRouter, refreshScans],
  );

  const importRouterClients = useCallback(
    async (clients: RouterClient[]) => {
      setBusyAction("router-import");
      try {
        const status = await api.importRouterClients(clients);
        setRouterStatus(status);
        pushToast("success", "Lista de router importada", `${clients.length} clientes cargados.`);
        await refreshReport();
        return status;
      } catch (error) {
        pushToast("error", "No se pudo importar la lista", getErrorMessage(error));
        return null;
      } finally {
        setBusyAction(null);
      }
    },
    [pushToast, refreshReport],
  );

  return {
    network,
    report,
    scans,
    speedHistory,
    videoHistory,
    routerStatus,
    identities,
    traffic,
    loading,
    refreshing,
    lookingUpPublic,
    scanProgress,
    speedProgress,
    videoProgress,
    busyAction,
    toasts,
    pushToast,
    dismissToast,
    refreshAll,
    lookupPublicInfo,
    startScan,
    cancelScan,
    startSpeedTest,
    cancelSpeedTest,
    startVideoTest,
    cancelVideoTest,
    authorizeDevice,
    saveDeviceAlias,
    resolveDeviceName,
    blockDevice,
    removeDevice,
    createBaseline,
    refreshWifi,
    updateOui,
    openScan,
    refreshRouter,
    configureRouter,
    logoutRouter,
    blockRouter,
    unblockRouter,
    importRouterClients,
    installOoklaCli,
  };
}
