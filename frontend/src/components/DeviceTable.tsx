import {
  Camera,
  ChevronRight,
  CircleHelp,
  Cpu,
  Gamepad2,
  Laptop,
  MonitorPlay,
  Printer,
  Router,
  Search,
  Server,
  Smartphone,
  Tablet,
  Tv,
  SlidersHorizontal,
} from "lucide-react";
import { useMemo, useState } from "react";
import type { DeviceFilter, DeviceProfile } from "../types";
import {
  categoryLabel,
  confidenceClass,
  connectionSummary,
  deviceName,
  nameSourceLabel,
  sortDevices,
  trustClass,
  trustLabel,
} from "../utils";

const FILTERS: Array<{ key: DeviceFilter; label: string }> = [
  { key: "todos", label: "Todos" },
  { key: "autorizados", label: "Autorizados" },
  { key: "noreconocidos", label: "No reconocidos" },
  { key: "pendientes", label: "Sin validar" },
  { key: "sospechosos", label: "Sospechosos" },
  { key: "intrusos", label: "Intrusos" },
];

export function DeviceIcon({ device }: { device: DeviceProfile }) {
  const category = device.category;
  const common = { size: 18, strokeWidth: 1.8 };
  if (device.is_gateway) return <Router {...common} />;
  if (category.includes("Telefono")) return <Smartphone {...common} />;
  if (category.includes("Tablet")) return <Tablet {...common} />;
  if (category.includes("PC")) return <Laptop {...common} />;
  if (category.includes("TV Box")) return <MonitorPlay {...common} />;
  if (category.includes("Smart TV")) return <Tv {...common} />;
  if (category.includes("Impresora")) return <Printer {...common} />;
  if (category.includes("Consola")) return <Gamepad2 {...common} />;
  if (category.includes("Servidor")) return <Server {...common} />;
  if (category.includes("Camara")) return <Camera {...common} />;
  if (category.includes("IoT") || category.includes("Router")) return <Cpu {...common} />;
  return <CircleHelp {...common} />;
}

interface DeviceTableProps {
  devices: DeviceProfile[];
  onSelect: (device: DeviceProfile) => void;
  compact?: boolean;
}

export function DeviceTable({ devices, onSelect, compact = false }: DeviceTableProps) {
  const [filter, setFilter] = useState<DeviceFilter>("todos");
  const [query, setQuery] = useState("");
  const [sortBy, setSortBy] = useState<"estado" | "ip" | "nombre" | "tipo">("estado");

  const filtered = useMemo(() => {
    const lowered = query.trim().toLowerCase();
    const result = devices.filter((device) => {
      if (filter === "autorizados" && device.trust_status !== "AUTORIZADO") return false;
      if (filter === "pendientes" && device.trust_status !== "SIN VALIDAR") return false;
      if (filter === "noreconocidos" && device.trust_status !== "NO RECONOCIDO") return false;
      if (filter === "sospechosos" && device.trust_status !== "SOSPECHOSO") return false;
      if (filter === "intrusos" && device.trust_status !== "INTRUSO") return false;
      if (!lowered) return true;
      return [
        device.ip,
        device.mac ?? "",
        device.alias ?? "",
        device.hostname ?? "",
        device.brand ?? "",
        device.model ?? "",
        device.os_family,
        device.category,
      ]
        .join(" ")
        .toLowerCase()
        .includes(lowered);
    });
    return sortDevices(result, sortBy);
  }, [devices, filter, query, sortBy]);

  const counts = useMemo(
    () => ({
      todos: devices.length,
      autorizados: devices.filter((d) => d.trust_status === "AUTORIZADO").length,
      pendientes: devices.filter((d) => d.trust_status === "SIN VALIDAR").length,
      noreconocidos: devices.filter((d) => d.trust_status === "NO RECONOCIDO").length,
      sospechosos: devices.filter((d) => d.trust_status === "SOSPECHOSO").length,
      intrusos: devices.filter((d) => d.trust_status === "INTRUSO").length,
    }),
    [devices],
  );

  const visible = compact ? filtered.slice(0, 6) : filtered;

  return (
    <article className={`panel device-panel ${compact ? "device-panel--compact" : ""}`}>
      <div className="panel__header device-panel__header">
        <div>
          <span className="panel__eyebrow">Inventario en vivo</span>
          <h3>Dispositivos detectados</h3>
        </div>
        <div className="device-panel__tools">
          <label className="search-field">
            <Search size={15} />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Buscar IP, MAC, marca..."
              aria-label="Buscar dispositivo"
            />
          </label>
          {!compact && (
            <label className="select-field">
              <SlidersHorizontal size={14} />
              <select
                value={sortBy}
                onChange={(event) =>
                  setSortBy(event.target.value as "estado" | "ip" | "nombre" | "tipo")
                }
                aria-label="Ordenar dispositivos"
              >
                <option value="estado">Estado</option>
                <option value="ip">IP</option>
                <option value="nombre">Nombre</option>
                <option value="tipo">Tipo</option>
              </select>
            </label>
          )}
        </div>
      </div>

      {!compact && (
        <div className="filter-row">
          {FILTERS.map((item) => (
            <button
              key={item.key}
              type="button"
              className={`filter-chip ${filter === item.key ? "filter-chip--active" : ""}`}
              onClick={() => setFilter(item.key)}
            >
              {item.label}
              <span>{counts[item.key]}</span>
            </button>
          ))}
        </div>
      )}

      {visible.length === 0 ? (
        <div className="empty-state">
          <Search size={26} />
          <strong>No hay dispositivos para mostrar</strong>
          <span>Ejecuta un escaneo o cambia los filtros.</span>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="device-table">
            <thead>
              <tr>
                <th>Estado</th>
                <th>Dispositivo</th>
                <th>IP / MAC</th>
                <th>Fabricante / Modelo</th>
                <th>SO / Tipo</th>
                <th>Conexión</th>
                <th>Confianza</th>
                <th aria-label="Abrir" />
              </tr>
            </thead>
            <tbody>
              {visible.map((device) => (
                <tr
                  key={device.mac ?? device.ip}
                  className="device-row"
                  onClick={() => onSelect(device)}
                  tabIndex={0}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") onSelect(device);
                  }}
                >
                  <td>
                    <span className={trustClass(device.trust_status)}>
                      {trustLabel(device.trust_status)}
                    </span>
                  </td>
                  <td>
                    <div className="device-name">
                      <span className={`device-name__icon ${device.is_gateway ? "is-gateway" : ""}`}>
                        <DeviceIcon device={device} />
                      </span>
                      <div>
                        <strong>{deviceName(device)}</strong>
                        <span>
                          {device.hostname && device.hostname !== deviceName(device)
                            ? device.hostname
                            : device.connection_type ?? "Equipo de red"}
                          {device.name_source && (
                            <em className="name-source-chip">
                              {nameSourceLabel(device.name_source)}
                            </em>
                          )}
                          {device.is_new && <em className="new-chip">Nuevo</em>}
                          {device.router_blocked && (
                            <em className="new-chip new-chip--router">Bloqueado en router</em>
                          )}
                        </span>
                      </div>
                    </div>
                  </td>
                  <td>
                    <div className="mono-cell">
                      <strong>{device.ip}</strong>
                      <span>{device.mac ?? "MAC no detectada"}</span>
                    </div>
                  </td>
                  <td>
                    <div className="mono-cell">
                      <strong>{device.brand ?? "Desconocido"}</strong>
                      <span>{device.model ?? "—"}</span>
                    </div>
                  </td>
                  <td>
                    <div className="mono-cell">
                      <strong>{device.os_family}</strong>
                      <span>{categoryLabel(device.category)}</span>
                    </div>
                  </td>
                  <td>
                    <div className="mono-cell">
                      <strong>{connectionSummary(device)}</strong>
                      <span>{device.open_ports.length} puertos abiertos</span>
                    </div>
                  </td>
                  <td>
                    <span className={confidenceClass(device.confidence)}>
                      {device.confidence} · {device.confidence_score}
                    </span>
                  </td>
                  <td>
                    <ChevronRight size={17} className="row-chevron" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {compact && filtered.length > 6 && (
        <div className="device-panel__more">
          {filtered.length - 6} dispositivos más en la vista completa
        </div>
      )}
    </article>
  );
}
