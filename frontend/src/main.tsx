import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./styles.css";
import "./pwa.css";

const container = document.getElementById("root");
if (!container) {
  throw new Error("No se encontró el elemento root de la aplicación.");
}

createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

if (import.meta.env.PROD && "serviceWorker" in navigator && window.isSecureContext) {
  window.addEventListener("load", () => {
    void navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch((error: unknown) => {
      console.warn("No se pudo registrar el service worker de la PWA.", error);
    });
  });
}
