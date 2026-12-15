import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";

const HEARTBEAT_INTERVAL_MS = 15_000;

function createClientId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `client-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

export function useAppLifecycle() {
  const [canExit, setCanExit] = useState(false);
  const [exiting, setExiting] = useState(false);
  const [closed, setClosed] = useState(false);
  const stopPresenceRef = useRef<(() => void) | null>(null);
  const exitingRef = useRef(false);

  useEffect(() => {
    let cancelled = false;
    let active = false;
    let leaving = false;
    let heartbeatTimer: number | null = null;
    let clientId = "";

    const clearHeartbeat = () => {
      if (heartbeatTimer !== null) {
        window.clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    };

    const sendHeartbeat = () => {
      if (!active || cancelled || leaving) return;
      void api.presenceHeartbeat(clientId).catch(() => {
        // Backend may be shutting down; nothing to recover here.
      });
    };

    const leave = () => {
      if (!active || leaving) return;
      leaving = true;
      clearHeartbeat();
      api.presenceLeave(clientId);
    };

    const onPageHide = () => leave();
    const onBeforeUnload = () => leave();
    const onVisibilityChange = () => sendHeartbeat();
    const onPageShow = (event: PageTransitionEvent) => {
      if (!event.persisted || !active) return;
      leaving = false;
      sendHeartbeat();
      if (heartbeatTimer === null) {
        heartbeatTimer = window.setInterval(sendHeartbeat, HEARTBEAT_INTERVAL_MS);
      }
    };

    const stopPresence = () => {
      active = false;
      clearHeartbeat();
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("beforeunload", onBeforeUnload);
      window.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("pageshow", onPageShow);
      stopPresenceRef.current = null;
    };
    stopPresenceRef.current = stopPresence;

    void (async () => {
      try {
        const health = await api.health();
        if (cancelled) return;
        const available = Boolean(health.can_exit);
        setCanExit(available);
        if (!available) return;
        active = true;
        clientId = createClientId();
        try {
          await api.presenceHeartbeat(clientId);
        } catch {
          active = false;
          return;
        }
        if (cancelled) {
          api.presenceLeave(clientId);
          return;
        }
        window.addEventListener("pagehide", onPageHide);
        window.addEventListener("beforeunload", onBeforeUnload);
        window.addEventListener("visibilitychange", onVisibilityChange);
        window.addEventListener("pageshow", onPageShow);
        heartbeatTimer = window.setInterval(sendHeartbeat, HEARTBEAT_INTERVAL_MS);
      } catch {
        if (!cancelled) setCanExit(false);
      }
    })();

    return () => {
      cancelled = true;
      if (active) leave();
      stopPresence();
    };
  }, []);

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

  return { canExit, exiting, closed, requestExit };
}
