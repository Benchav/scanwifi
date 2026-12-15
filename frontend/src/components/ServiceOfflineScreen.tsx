import { Play, ShieldCheck } from "lucide-react";
import { useState } from "react";

export function ServiceOfflineScreen() {
  const [launching, setLaunching] = useState(false);

  return (
    <div className="exit-closed service-offline">
      <img src="/icons/icon-192.png" alt="" className="exit-closed__logo" />
      <span className="panel__eyebrow">Servicio local detenido</span>
      <h1>El motor local no está en ejecución</h1>
      <p>
        La ventana de Scan WiFi JoshBen sigue disponible, pero para escanear la red, consultar
        Wi-Fi o medir velocidad necesitas iniciar el servicio local. Se detendrá de nuevo cuando
        cierres la aplicación.
      </p>
      <div className="service-offline__actions">
        <a
          className="btn btn--primary"
          href="scanwifi://start"
          onClick={() => setLaunching(true)}
        >
          <Play size={16} />
          {launching ? "Iniciando servicio..." : "Iniciar servicio y conectar"}
        </a>
        <span className="service-offline__hint">
          <ShieldCheck size={14} /> Edge puede pedir confirmación para abrir Scan WiFi JoshBen. La
          app reconectará automáticamente en cuanto el servicio responda. También puedes usar
          <strong> Abrir Scan WiFi JoshBen</strong> en Inicio.
        </span>
      </div>
    </div>
  );
}
