export type TrustStatus =
  | "AUTORIZADO"
  | "INTRUSO"
  | "SOSPECHOSO"
  | "NO RECONOCIDO"
  | "SIN VALIDAR"
  | "GATEWAY";

export type ConfidenceLevel = "Alta" | "Media" | "Baja";
export type JobStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type ViewKey =
  | "resumen"
  | "dispositivos"
  | "wifi"
  | "velocidad"
  | "video"
  | "historial"
  | "ajustes";
export type DeviceFilter =
  | "todos"
  | "autorizados"
  | "pendientes"
  | "noreconocidos"
  | "sospechosos"
  | "intrusos";

export type NameProbeStatus = "found" | "generic" | "empty" | "skipped" | "error";

export interface NameDiagnostic {
  protocol: string;
  status: NameProbeStatus;
  value: string | null;
  detail: string;
}

export interface IdentitySummary {
  identity_id: string | null;
  label: string;
  owner: string | null;
  trusted: boolean;
  macs: string[];
  primary_mac: string;
  last_ip: string | null;
  expected_category: string | null;
  expected_os: string | null;
}

export interface EvidenceItem {
  source: string;
  detail: string;
  weight: number;
}

export interface NetworkSignal {
  ip: string;
  source: string;
  key: string;
  value: string;
  metadata: Record<string, unknown>;
}

export interface NameCandidate {
  value: string;
  source: string;
  weight: number;
}

export interface DeviceProfile {
  ip: string;
  mac: string | null;
  mac_randomized: boolean;
  is_gateway: boolean;
  is_local_host: boolean;
  hostname: string | null;
  display_name: string | null;
  name_source: string | null;
  name_confidence: ConfidenceLevel | null;
  alias: string | null;
  owner: string | null;
  os_family: string;
  category: string;
  brand: string | null;
  model: string | null;
  confidence: ConfidenceLevel;
  confidence_score: number;
  trust_status: TrustStatus;
  trust_note: string | null;
  open_ports: number[];
  services: string[];
  fingerprint_id: string | null;
  evidence: EvidenceItem[];
  raw_signals: NetworkSignal[];
  name_candidates: NameCandidate[];
  name_diagnostics: NameDiagnostic[];
  identity_id: string | null;
  linked_macs: string[];
  first_seen: string | null;
  last_seen: string | null;
  is_new: boolean;
  connection_type: string | null;
  band: string | null;
  link_speed_rx_mbps: number | null;
  link_speed_tx_mbps: number | null;
  signal_percent: number | null;
  router_hostname: string | null;
  router_interface: string | null;
  router_band: string | null;
  router_rssi: number | null;
  router_active: boolean | null;
  router_blocked: boolean | null;
  router_block_method: string | null;
  router_source: string | null;
}

export interface NetworkContext {
  interface_name: string;
  local_ip: string;
  local_mac: string | null;
  subnet_cidr: string;
  gateway_ip: string | null;
}

export interface ScanReport {
  scan_id: string;
  started_at: string;
  completed_at: string;
  duration_seconds: number;
  network: NetworkContext;
  total_devices: number;
  authorized_count: number;
  intruder_count: number;
  suspicious_count: number;
  unrecognized_count: number;
  devices: DeviceProfile[];
}

export interface ScanRunSummary {
  scan_id: string;
  started_at: string;
  completed_at: string;
  duration_seconds: number;
  subnet_cidr: string;
  total_devices: number;
  authorized_count: number;
  intruder_count: number;
  suspicious_count: number;
  unrecognized_count: number;
}

export interface WifiNetwork {
  ssid: string;
  bssid: string | null;
  signal_percent: number | null;
  band: string | null;
  channel: number | null;
  radio_type: string | null;
  authentication: string | null;
  encryption: string | null;
}

export interface WifiStatus {
  supported: boolean;
  connected: boolean;
  interface_name: string | null;
  description: string | null;
  ssid: string | null;
  bssid: string | null;
  band: string | null;
  channel: number | null;
  radio_type: string | null;
  authentication: string | null;
  encryption: string | null;
  signal_percent: number | null;
  rssi: number | null;
  link_rx_mbps: number | null;
  link_tx_mbps: number | null;
  multi_band: boolean;
  available_bands: string[];
  networks: WifiNetwork[];
  error: string | null;
  scanned_at: string;
}

export interface NetworkOverview {
  interface_name: string;
  local_ip: string;
  local_mac: string | null;
  subnet_cidr: string;
  gateway_ip: string | null;
  public_ip: string | null;
  isp: string | null;
  public_ip_source: string | null;
  wifi: WifiStatus;
  dns_servers: string[];
}

export interface TrafficSample {
  interface_name: string;
  rx_kbps: number;
  tx_kbps: number;
  sampled_at: string;
}

export interface SpeedTestResult {
  id: number | null;
  tested_at: string;
  download_mbps: number;
  upload_mbps: number;
  ping_ms: number;
  jitter_ms: number;
  isp: string | null;
  server_name: string | null;
  server_id: string | null;
  public_ip: string | null;
  source: string;
  duration_seconds: number;
  engine: string;
  tool_version: string | null;
  packet_loss_percent: number | null;
  loaded_latency_ms: number | null;
  data_used_mb: number | null;
  result_url: string | null;
}

export interface SpeedTestHistory {
  latest: SpeedTestResult | null;
  history: SpeedTestResult[];
}

export type VideoTierStatus =
  | "supported_with_margin"
  | "supported"
  | "borderline"
  | "unsupported";

export interface VideoQualityTier {
  quality_key: string;
  label: string;
  resolution: string;
  reference_bitrate_mbps: number;
  required_mbps: number;
  status: VideoTierStatus;
  headroom_mbps: number;
  detail: string;
}

export interface VideoQualityResult {
  id: number | null;
  tested_at: string;
  engine: string;
  server_name: string | null;
  server_id: string | null;
  isp: string | null;
  public_ip: string | null;
  sustained_download_mbps: number;
  peak_download_mbps: number;
  p10_download_mbps: number;
  sustained_upload_mbps: number | null;
  latency_idle_ms: number;
  latency_p95_ms: number;
  jitter_ms: number;
  loaded_latency_ms: number | null;
  latency_increase_ms: number | null;
  stability_score: number;
  confidence: ConfidenceLevel;
  max_quality: string;
  max_quality_key: string;
  video_call_quality: string;
  data_used_mb: number;
  duration_seconds: number;
  wifi_ssid: string | null;
  wifi_band: string | null;
  wifi_channel: number | null;
  wifi_signal_percent: number | null;
  wifi_rssi: number | null;
  wifi_link_rx_mbps: number | null;
  wifi_radio_type: string | null;
  warnings: string[];
  recommendations: string[];
  tiers: VideoQualityTier[];
  details: Record<string, unknown>;
}

export interface VideoTestHistory {
  latest: VideoQualityResult | null;
  history: VideoQualityResult[];
}

export interface JobView {
  job_id: string;
  kind: string;
  status: JobStatus;
  progress: number;
  message: string;
  error: string | null;
  started_at: string | null;
  completed_at: string | null;
}

export interface JobEvent {
  job_id: string;
  status: JobStatus;
  progress: number;
  message: string;
  error: string | null;
}

export interface ActionResponse {
  ok: boolean;
  message: string;
  report: ScanReport | null;
}

export interface ScanRequest {
  subnet?: string | null;
  interface?: string | null;
  fast_mode?: boolean;
  deep_sweep?: boolean;
  enable_port_probe?: boolean;
  mode?: "rapido" | "completo" | "profundo";
}

export interface ScanModeInfo {
  key: "rapido" | "completo" | "profundo";
  label: string;
  description: string;
}

export interface ToastMessage {
  id: number;
  kind: "success" | "error" | "info";
  title: string;
  message?: string;
}

export interface PresenceDevice {
  ip: string;
  mac: string | null;
  display_name: string | null;
  hostname: string | null;
  category: string;
  os_family: string;
  online: boolean;
  last_seen: string | null;
  disappeared_at: string | null;
  appeared_at: string | null;
  events: string[];
}

export interface PresenceSession {
  session_id: string;
  active: boolean;
  started_at: string;
  expires_at: string;
  interval_seconds: number;
  reliability: string;
  instruction: string;
  devices: PresenceDevice[];
}

export interface RouterClient {
  mac: string | null;
  ip: string | null;
  hostname: string | null;
  active: boolean | null;
  interface_type: string | null;
  band: string | null;
  rssi: number | null;
  lease_seconds: number | null;
  blocked: boolean | null;
  block_method: string | null;
  source: string;
}

export interface RouterStatus {
  detected: boolean;
  provider: string | null;
  manufacturer: string | null;
  model: string | null;
  firmware: string | null;
  admin_url: string | null;
  admin_title: string | null;
  gateway_ip: string | null;
  supports_client_list: boolean;
  supports_block: boolean;
  supports_unblock: boolean;
  supports_wifi_access_control: boolean;
  supports_pause: boolean;
  supports_wifi_password: boolean;
  connected: boolean;
  authenticated: boolean;
  session_active: boolean;
  login_method: string | null;
  session_started_at: string | null;
  session_last_used_at: string | null;
  session_expires_at: string | null;
  error: string | null;
  clients: RouterClient[];
  checked_at: string;
}

export interface WifiCredentials {
  ssid: string;
  password: string;
  security: string | null;
  source: string;
  qr_payload: string;
  qr_svg_data_uri: string;
}

export interface SpeedTestEngineStatus {
  engine: string;
  ookla_detected: boolean;
  path: string | null;
  version: string | null;
  tools_dir: string;
}
