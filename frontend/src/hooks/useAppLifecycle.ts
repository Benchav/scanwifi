import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";

const HEARTBEAT_INTERVAL_MS = 15_000;

interface HealthInfo {
  ok: boolean;
  canExit: boolean;
}

function createClientId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `client-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

async function fetchHealth(): Promise<HealthInfo | null> {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 2500);
  try {
    const response = await fetch("/api/health", {
      cache: "no-store",
      signal: controller.signal,
    });
    if (!response.ok) return null;
    const data = (await response.json()) as { status?: string; can_exit?: boolean };
    if (data.status !== "ok") return null;
    return { ok: true, canExit: Boolean(data.can_exit) };
  } catch {
    return null;
  } finally {
    window.clearTimeout(timeout);
  }
}

export function useAppLifecycle() {
  const [backendOnline, setBackendOnline] = useState<boolean | null>(null);
  const [canExit, setCanExit] = useState(false);
  const [exiting, setExiting] = useState(false);
  const [closed, setClosed] = useState(false);
  const stopPresenceRef = useRef<(() => void) | null>(null);
  const exitingRef = useRef(false);

  // Poll the local backend. When it returns after being offline, reload once
  // so the dashboard rebuilds its data and reconnects cleanly.
  useEffect(() => {
    let cancelled = false;
    let timer: number | null = null;
    let failures = 0;
    let wasOffline = false;

    const poll = async () => {
      const health = await fetchHealth();
      if (cancelled) return;
      if (health) {
        failures = 0;
        if (wasOffline && !exitingRef.current) {
          window.location.reload();
          return;
        }
        setBackendOnline(true);
        setCanExit(health.canExit);
        timer = window.setTimeout(() => void poll(), 3000);
        return;
      }
      failures += 1;
      if (failures >= 2) {
        wasOffline = true;
        setBackendOnline(false);
        setCanExit(false);
      }
      timer = window.setTimeout(() => void poll(), failures >= 2 ? 1000 : 600);
    };

    void poll();
    return () => {
      cancelled = true;
      if (timer !== null) window.clearTimeout(timer);
    };
  }, []);

  // Register this window as an active frontend client. pagehide/beforeunload
  // sendBeacon lets the backend stop shortly after the window is closed.
  useEffect(() => {
    if (backendOnline !== true || !canExit) return;
    const clientId = createClientId();
    let leaving = false;
    let timer: number | null = null;

    const heartbeat = () => {
      if (leaving) return;
      void api.presenceHeartbeat(clientId).catch(() => {
        // Backend may be shutting down.
      });
    };

    const clearTimer = () => {
      if (timer !== null) {
        window.clearInterval(timer);
        timer = null;
      }
    };

    const leave = () => {
      if (leaving) return;
      leaving = true;
      clearTimer();
      api.presenceLeave(clientId);
    };

    const onPageShow = (event: PageTransitionEvent) => {
      if (!event.persisted) return;
      leaving = false;
      heartbeat();
      if (timer === null) {
        timer = window.setInterval(heartbeat, HEARTBEAT_INTERVAL_MS);
      }
    };

    const stopPresence = () => {
      leave();
      window.removeEventListener("pagehide", leave);
      window.removeEventListener("beforeunload", leave);
      window.removeEventListener("visibilitychange", heartbeat);
      window.removeEventListener("pageshow", onPageShow);
    };
    stopPresenceRef.current = stopPresence;

    void api
      .presenceHeartbeat(clientId)
      .then(() => {
        if (leaving) {
          api.presenceLeave(clientId);
          return;
        }
        window.addEventListener("pagehide", leave);
        window.addEventListener("beforeunload", leave);
        window.addEventListener("visibilitychange", heartbeat);
        window.addEventListener("pageshow", onPageShow);
        timer = window.setInterval(heartbeat, HEARTBEAT_INTERVAL_MS);
      })
      .catch(() => {
        // If registration failed the connectivity poll will detect it.
      });

    return () => {
      stopPresenceRef.current = null;
      stopPresence();
    };
  }, [backendOnline, canExit]);

  const requestExit = useCallback(async () => {
    if (exitingRef.current) return;
    exitingRef.current = true;
    setExiting(true);
    try {
      await api.exitApp();
      stopPresenceRef.current?.();
      window.setTimeout(() => {
        try {
          window.close();
        } catch {
          // Browser blocked window.close(); the closed screen below is shown.
        }
        window.setTimeout(() => setClosed(true), 350);
      }, 650);
    } catch (error) {
      exitingRef.current = false;
      setExiting(false);
      throw error;
    }
  }, []);

  return { backendOnline, canExit, exiting, closed, requestExit };
}
