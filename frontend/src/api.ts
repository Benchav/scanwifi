import type {
  ActionResponse,
  IdentitySummary,
  JobEvent,
  JobView,
  NetworkOverview,
  PresenceSession,
  RouterClient,
  RouterStatus,
  ScanReport,
  ScanRequest,
  ScanRunSummary,
  SpeedTestEngineStatus,
  SpeedTestHistory,
  TrafficSample,
  VideoTestHistory,
  WifiCredentials,
  WifiStatus,
} from "./types";

const API_BASE = "/api";

class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!response.ok) {
    let detail = `Error ${response.status}`;
    try {
      const body = (await response.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      // Keep the HTTP status message when the body is not JSON.
    }
    throw new ApiError(detail, response.status);
  }
  if (response.status === 204) return undefined as T;
  const text = await response.text();
  if (!text) return undefined as T;
  return JSON.parse(text) as T;
}

export const api = {
  health: () => request<Record<string, unknown> & { can_exit?: boolean }>("/health"),
  exitApp: () =>
    request<{ ok: boolean; message: string }>("/app/exit", {
      method: "POST",
      headers: { "X-ScanWiFi-Action": "exit" },
    }),
  presenceHeartbeat: (clientId: string) =>
    request<{ tracked: boolean }>(
      `/app/presence/heartbeat?client_id=${encodeURIComponent(clientId)}`,
      { method: "POST" },
    ),
  presenceLeave: (clientId: string) => {
    const url = `${API_BASE}/app/presence/leave?client_id=${encodeURIComponent(clientId)}`;
    try {
      if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {
        if (navigator.sendBeacon(url)) return;
      }
    } catch {
      // Fall back to fetch keepalive below.
    }
    try {
      void fetch(url, { method: "POST", keepalive: true });
    } catch {
      // Closing the page is best effort.
    }
  },
  network: (includePublic = false) =>
    request<NetworkOverview>(`/network${includePublic ? "?include_public=true" : ""}`),
  wifi: (force = false) => request<WifiStatus>(`/wifi?include_nearby=true&force=${force}`),
  wifiCredentials: () =>
    request<WifiCredentials>("/wifi/credentials", {
      method: "POST",
    }),
  traffic: () => request<TrafficSample>("/network/traffic"),
  latestScan: () => request<ScanReport | null>("/scans/latest"),
  scans: (limit = 30) => request<ScanRunSummary[]>(`/scans?limit=${limit}`),
  scanDetail: (scanId: string) => request<ScanReport>(`/scans/${encodeURIComponent(scanId)}`),
  startScan: (payload: ScanRequest) =>
    request<{ job_id: string }>("/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  scanJob: (jobId: string) => request<JobView>(`/scan/${encodeURIComponent(jobId)}`),
  cancelScan: (jobId: string) =>
    request<JobView>(`/scan/${encodeURIComponent(jobId)}/cancel`, { method: "POST" }),
  trustDevice: (
    identifier: string,
    alias?: string,
    trusted = true,
    linkToMac?: string,
  ) =>
    request<ActionResponse>(`/devices/${encodeURIComponent(identifier)}/trust`, {
      method: "POST",
      body: JSON.stringify({
        alias: alias || null,
        trusted,
        link_to_mac: linkToMac || null,
      }),
    }),
  saveDeviceAlias: (identifier: string, alias: string) =>
    request<ActionResponse>(`/devices/${encodeURIComponent(identifier)}/alias`, {
      method: "PUT",
      body: JSON.stringify({ alias }),
    }),
  resolveDeviceName: (identifier: string) =>
    request<ActionResponse>(`/devices/${encodeURIComponent(identifier)}/resolve-name`, {
      method: "POST",
    }),
  identities: () => request<IdentitySummary[]>("/identities"),
  blockDevice: (identifier: string) =>
    request<ActionResponse>(`/devices/${encodeURIComponent(identifier)}/block`, {
      method: "POST",
    }),
  removeDevice: (identifier: string) =>
    request<ActionResponse>(`/devices/${encodeURIComponent(identifier)}`, { method: "DELETE" }),
  createBaseline: (approveAll = true, macs: string[] = []) =>
    request<ActionResponse>("/baseline", {
      method: "POST",
      body: JSON.stringify({ approve_all: approveAll, macs }),
    }),
  startSpeedTest: () =>
    request<{ job_id: string }>("/speedtest", { method: "POST" }),
  speedTestJob: (jobId: string) =>
    request<JobView>(`/speedtest/${encodeURIComponent(jobId)}`),
  cancelSpeedTest: (jobId: string) =>
    request<JobView>(`/speedtest/${encodeURIComponent(jobId)}/cancel`, { method: "POST" }),
  startVideoTest: () =>
    request<{ job_id: string }>("/video-test", { method: "POST" }),
  videoTestJob: (jobId: string) =>
    request<JobView>(`/video-test/${encodeURIComponent(jobId)}`),
  cancelVideoTest: (jobId: string) =>
    request<JobView>(`/video-test/${encodeURIComponent(jobId)}/cancel`, {
      method: "POST",
    }),
  videoTestHistory: (limit = 30) =>
    request<VideoTestHistory>(`/video-test/history?limit=${limit}`),
  latestVideoTest: () => request<VideoTestHistory["latest"]>("/video-test/latest"),
  speedTestHistory: (limit = 30) =>
    request<SpeedTestHistory>(`/speedtest/history?limit=${limit}`),
  latestSpeedTest: () => request<SpeedTestHistory["latest"]>("/speedtest/latest"),
  speedTestEngine: () => request<SpeedTestEngineStatus>("/speedtest/engine"),
  installOoklaCli: (acceptLicense: boolean) =>
    request<{ ok: boolean; path: string; version: string; engine: string }>(
      "/speedtest/install-cli",
      {
        method: "POST",
        body: JSON.stringify({ accept_license: acceptLicense }),
      },
    ),
  routerStatus: (refresh = false) =>
    request<RouterStatus>(`/router${refresh ? "?refresh=true" : ""}`),
  configureRouter: (username: string, password: string, provider?: string, baseUrl?: string) =>
    request<RouterStatus>("/router/configure", {
      method: "POST",
      body: JSON.stringify({
        username,
        password,
        provider: provider || null,
        base_url: baseUrl || null,
      }),
    }),
  refreshRouter: () => request<RouterStatus>("/router/refresh", { method: "POST" }),
  logoutRouter: () => request<RouterStatus>("/router/logout", { method: "POST" }),
  importRouterClients: (clients: RouterClient[]) =>
    request<RouterStatus>("/router/import", {
      method: "POST",
      body: JSON.stringify({ clients }),
    }),
  blockInRouter: (mac: string) =>
    request<ActionResponse>("/router/block", {
      method: "POST",
      body: JSON.stringify({ mac }),
    }),
  unblockInRouter: (mac: string) =>
    request<ActionResponse>("/router/unblock", {
      method: "POST",
      body: JSON.stringify({ mac }),
    }),
  startValidation: (duration = 180) =>
    request<{ session: PresenceSession }>(`/validation/start?duration=${duration}`, {
      method: "POST",
    }),
  validationState: (sessionId: string) =>
    request<PresenceSession>(`/validation/${encodeURIComponent(sessionId)}`),
  stopValidation: (sessionId: string) =>
    request<PresenceSession>(`/validation/${encodeURIComponent(sessionId)}/stop`, {
      method: "POST",
    }),
  updateOui: () =>
    request<{ ok: boolean; prefixes: number; path: string }>("/oui/update", { method: "POST" }),
  system: () => request<Record<string, unknown>>("/system"),
  exportUrl: (format: "csv" | "json" | "md") => `${API_BASE}/export?format=${format}`,
};

export function subscribeToJob(
  jobId: string,
  kind: "scan" | "speedtest" | "video-test",
  onEvent: (event: JobEvent) => void,
  onError: (message: string) => void,
): () => void {
  const source = new EventSource(`${API_BASE}/${kind}/${encodeURIComponent(jobId)}/events`);
  source.addEventListener("progress", (event) => {
    try {
      onEvent(JSON.parse((event as MessageEvent).data) as JobEvent);
    } catch {
      onError("No se pudo interpretar el progreso del trabajo.");
    }
  });
  source.onerror = () => {
    source.close();
  };
  return () => source.close();
}

export { ApiError };
