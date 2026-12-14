import type {
  ActionResponse,
  JobEvent,
  JobView,
  NetworkOverview,
  ScanReport,
  ScanRequest,
  ScanRunSummary,
  SpeedTestHistory,
  TrafficSample,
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
  health: () => request<Record<string, unknown>>("/health"),
  network: () => request<NetworkOverview>("/network"),
  wifi: (force = false) => request<WifiStatus>(`/wifi?include_nearby=true&force=${force}`),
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
  trustDevice: (identifier: string, alias?: string, trusted = true) =>
    request<ActionResponse>(`/devices/${encodeURIComponent(identifier)}/trust`, {
      method: "POST",
      body: JSON.stringify({ alias: alias || null, trusted }),
    }),
  saveDeviceAlias: (identifier: string, alias: string) =>
    request<ActionResponse>(`/devices/${encodeURIComponent(identifier)}/alias`, {
      method: "PUT",
      body: JSON.stringify({ alias }),
    }),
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
  speedTestHistory: (limit = 30) =>
    request<SpeedTestHistory>(`/speedtest/history?limit=${limit}`),
  latestSpeedTest: () => request<SpeedTestHistory["latest"]>("/speedtest/latest"),
  updateOui: () =>
    request<{ ok: boolean; prefixes: number; path: string }>("/oui/update", { method: "POST" }),
  system: () => request<Record<string, unknown>>("/system"),
  exportUrl: (format: "csv" | "json" | "md") => `${API_BASE}/export?format=${format}`,
};

export function subscribeToJob(
  jobId: string,
  kind: "scan" | "speedtest",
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
