import type { DeviceProfile, TrustStatus } from "./types";

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("es-NI", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

export function formatTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("es-NI", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(date);
}

export function formatRelative(value: string | null | undefined): string {
  if (!value) return "nunca";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "nunca";
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 60) return "ahora mismo";
  if (seconds < 3600) return `hace ${Math.floor(seconds / 60)} min`;
  if (seconds < 86400) return `hace ${Math.floor(seconds / 3600)} h`;
  return `hace ${Math.floor(seconds / 86400)} d`;
}

export function formatMbps(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return new Intl.NumberFormat("es-NI", {
    maximumFractionDigits: value >= 100 ? 1 : 2,
  }).format(value);
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)} s`;
  const minutes = Math.floor(seconds / 60);
  const rest = Math.round(seconds % 60);
  return `${minutes} min ${rest} s`;
}

export function formatKbps(value: number): string {
  if (value >= 1000) return `${(value / 1000).toFixed(2)} Mbps`;
  return `${Math.round(value)} kbps`;
}

export function deviceName(device: DeviceProfile): string {
  const alias = device.alias?.trim();
  const usableAlias = alias && !/^dispositivo\s/i.test(alias) ? alias : null;
  return (
    device.display_name ||
    usableAlias ||
    device.hostname ||
    "Nombre no expuesto"
  );
}

export function nameSourceLabel(source: string | null | undefined): string {
  if (!source) return "Sin nombre expuesto";
  const labels: Record<string, string> = {
    manual: "Nombre personalizado",
    local: "Sistema local",
    mdns: "mDNS / Bonjour",
    ssdp: "UPnP / SSDP",
    netbios: "NetBIOS",
    llmnr: "LLMNR",
    snmp: "SNMP",
    rdns: "DNS inverso",
    http: "Título web",
    router: "Router / DHCP",
    gateway: "Puerta de enlace",
    nmap: "Nmap",
    wsd: "WS-Discovery",
  };
  return labels[source] ?? source;
}

export function diagnosticStatusLabel(status: string): string {
  const labels: Record<string, string> = {
    found: "Nombre real",
    generic: "Respuesta genérica",
    empty: "Sin respuesta",
    skipped: "No consultado",
    error: "Error",
  };
  return labels[status] ?? status;
}

export function categoryLabel(category: string): string {
  return category === "Telefono" ? "Teléfono" : category;
}

export function trustLabel(status: TrustStatus): string {
  if (status === "SIN VALIDAR") return "Sin validar";
  if (status === "GATEWAY") return "Gateway";
  if (status === "NO RECONOCIDO") return "No reconocido";
  return status.charAt(0) + status.slice(1).toLowerCase();
}

export function trustClass(status: TrustStatus): string {
  switch (status) {
    case "AUTORIZADO":
      return "badge badge--authorized";
    case "INTRUSO":
      return "badge badge--intruder";
    case "SOSPECHOSO":
      return "badge badge--suspicious";
    case "NO RECONOCIDO":
      return "badge badge--unrecognized";
    case "GATEWAY":
      return "badge badge--gateway";
    default:
      return "badge badge--unverified";
  }
}

export function confidenceClass(confidence: string): string {
  if (confidence === "Alta") return "confidence confidence--high";
  if (confidence === "Media") return "confidence confidence--medium";
  return "confidence confidence--low";
}

export function signalClass(percent: number | null | undefined): string {
  if (!percent) return "signal signal--bad";
  if (percent >= 75) return "signal signal--great";
  if (percent >= 50) return "signal signal--good";
  if (percent >= 25) return "signal signal--fair";
  return "signal signal--bad";
}

export function connectionSummary(device: DeviceProfile): string {
  if (device.is_gateway) return "Router / AP";
  if (device.is_local_host) {
    const parts = [device.connection_type ?? "LAN"];
    if (device.band) parts.push(device.band);
    return parts.join(" · ");
  }
  if (device.router_interface) {
    const parts = [
      device.router_interface.toLowerCase().includes("802.11")
        ? "Wi-Fi"
        : device.router_interface,
    ];
    if (device.router_band || device.band) parts.push(device.router_band ?? device.band ?? "");
    if (device.router_rssi !== null) parts.push(`${device.router_rssi} dBm`);
    return parts.filter(Boolean).join(" · ");
  }
  if (device.band) return `${device.connection_type ?? "LAN"} · ${device.band}`;
  return `${device.connection_type ?? "LAN"} · banda no detectable`;
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return "Ocurrió un error inesperado.";
}

export function sortDevices(
  devices: DeviceProfile[],
  sortBy: "estado" | "ip" | "nombre" | "tipo",
): DeviceProfile[] {
  const copy = [...devices];
  const compareIp = (a: DeviceProfile, b: DeviceProfile) => {
    const left = a.ip.split(".").map(Number);
    const right = b.ip.split(".").map(Number);
    for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
      const diff = (left[index] ?? 0) - (right[index] ?? 0);
      if (diff !== 0) return diff;
    }
    return 0;
  };
  if (sortBy === "ip") {
    return copy.sort(compareIp);
  }
  if (sortBy === "nombre") {
    return copy.sort((a, b) => deviceName(a).localeCompare(deviceName(b), "es"));
  }
  if (sortBy === "tipo") {
    return copy.sort((a, b) => a.category.localeCompare(b.category, "es"));
  }
  const order: Record<TrustStatus, number> = {
    INTRUSO: 0,
    SOSPECHOSO: 1,
    "NO RECONOCIDO": 2,
    "SIN VALIDAR": 3,
    AUTORIZADO: 4,
    GATEWAY: 5,
  };
  return copy.sort(
    (a, b) => order[a.trust_status] - order[b.trust_status] || compareIp(a, b),
  );
}
