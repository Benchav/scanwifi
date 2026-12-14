import { useCallback, useEffect, useState } from "react";

interface BeforeInstallPromptEvent extends Event {
  readonly platforms: string[];
  readonly userChoice: Promise<{ outcome: "accepted" | "dismissed"; platform: string }>;
  prompt: () => Promise<void>;
}

export type OnboardingFocus = "welcome" | "network" | "install" | "permissions";
export type InstallOutcome = "accepted" | "dismissed" | "unavailable" | "error";

const CONSENT_KEY = "scanwifi.pwa.network-consent.v1";
const ONBOARDING_KEY = "scanwifi.pwa.onboarding-seen.v1";

function readFlag(key: string): boolean {
  try {
    return window.localStorage.getItem(key) === "1";
  } catch {
    return false;
  }
}

function writeFlag(key: string, value: boolean): void {
  try {
    if (value) {
      window.localStorage.setItem(key, "1");
    } else {
      window.localStorage.removeItem(key);
    }
  } catch {
    // Private browsing or disabled storage: keep in-memory state only.
  }
}

function isStandalone(): boolean {
  const media = window.matchMedia?.("(display-mode: standalone)").matches ?? false;
  const ios = Boolean((navigator as Navigator & { standalone?: boolean }).standalone);
  return media || ios;
}

function currentNotificationPermission(): NotificationPermission | "unsupported" {
  if (typeof Notification === "undefined") return "unsupported";
  return Notification.permission;
}

interface WindowWithInstallPrompt extends Window {
  __scanwifiInstallPrompt?: BeforeInstallPromptEvent | null;
}

function storedInstallPrompt(): BeforeInstallPromptEvent | null {
  return (window as WindowWithInstallPrompt).__scanwifiInstallPrompt ?? null;
}

export function usePwa() {
  const [standalone, setStandalone] = useState(isStandalone);
  const [installed, setInstalled] = useState(isStandalone);
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(
    storedInstallPrompt,
  );
  const [installing, setInstalling] = useState(false);
  const [networkConsent, setNetworkConsent] = useState(() => readFlag(CONSENT_KEY));
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const [onboardingFocus, setOnboardingFocus] = useState<OnboardingFocus>("welcome");
  const [notificationPermission, setNotificationPermission] = useState(currentNotificationPermission);
  const [storagePersisted, setStoragePersisted] = useState<boolean | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const wantsInstall = params.get("instalar") === "1" || params.get("pwa") === "1";
    if (wantsInstall) {
      params.delete("instalar");
      params.delete("pwa");
      const query = params.toString();
      window.history.replaceState(
        null,
        "",
        `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`,
      );
    }

    const media = window.matchMedia("(display-mode: standalone)");
    const onModeChange = () => {
      const value = isStandalone();
      setStandalone(value);
      if (value) setInstalled(true);
    };
    const onBeforeInstall = (event: Event) => {
      event.preventDefault();
      const promptEvent = event as BeforeInstallPromptEvent;
      (window as WindowWithInstallPrompt).__scanwifiInstallPrompt = promptEvent;
      setDeferredPrompt(promptEvent);
    };
    const onPromptReady = () => {
      setDeferredPrompt(storedInstallPrompt());
    };
    const onInstalled = () => {
      (window as WindowWithInstallPrompt).__scanwifiInstallPrompt = null;
      setInstalled(true);
      setStandalone(true);
      setDeferredPrompt(null);
    };

    media.addEventListener?.("change", onModeChange);
    window.addEventListener("beforeinstallprompt", onBeforeInstall);
    window.addEventListener("scanwifi-install-prompt-ready", onPromptReady);
    window.addEventListener("appinstalled", onInstalled);
    if (navigator.storage?.persisted) {
      void navigator.storage
        .persisted()
        .then(setStoragePersisted)
        .catch(() => setStoragePersisted(null));
    }

    if (wantsInstall) {
      setOnboardingOpen(true);
      setOnboardingFocus("install");
    } else if (!readFlag(ONBOARDING_KEY)) {
      setOnboardingOpen(true);
      setOnboardingFocus(readFlag(CONSENT_KEY) ? "welcome" : "network");
    }

    return () => {
      media.removeEventListener?.("change", onModeChange);
      window.removeEventListener("beforeinstallprompt", onBeforeInstall);
      window.removeEventListener("scanwifi-install-prompt-ready", onPromptReady);
      window.removeEventListener("appinstalled", onInstalled);
    };
  }, []);

  const openOnboarding = useCallback((focus: OnboardingFocus = "permissions") => {
    setOnboardingFocus(focus);
    setOnboardingOpen(true);
  }, []);

  const closeOnboarding = useCallback(() => {
    writeFlag(ONBOARDING_KEY, true);
    setOnboardingOpen(false);
  }, []);

  const grantNetworkConsent = useCallback(() => {
    writeFlag(CONSENT_KEY, true);
    writeFlag(ONBOARDING_KEY, true);
    setNetworkConsent(true);
    setOnboardingFocus("welcome");
  }, []);

  const revokeNetworkConsent = useCallback(() => {
    writeFlag(CONSENT_KEY, false);
    setNetworkConsent(false);
  }, []);

  const requestInstall = useCallback(async (): Promise<InstallOutcome> => {
    if (!deferredPrompt) return "unavailable";
    setInstalling(true);
    try {
      await deferredPrompt.prompt();
      const choice = await deferredPrompt.userChoice;
      (window as WindowWithInstallPrompt).__scanwifiInstallPrompt = null;
      setDeferredPrompt(null);
      if (choice.outcome === "accepted") {
        setInstalled(true);
        setStandalone(true);
        return "accepted";
      }
      return "dismissed";
    } catch {
      return "error";
    } finally {
      setInstalling(false);
    }
  }, [deferredPrompt]);

  const requestNotifications = useCallback(async () => {
    if (typeof Notification === "undefined") {
      setNotificationPermission("unsupported");
      return "unsupported" as const;
    }
    const result = await Notification.requestPermission();
    setNotificationPermission(result);
    return result;
  }, []);

  const requestPersistentStorage = useCallback(async () => {
    if (!navigator.storage?.persist) {
      setStoragePersisted(false);
      return false;
    }
    try {
      const result = await navigator.storage.persist();
      setStoragePersisted(result);
      return result;
    } catch {
      return false;
    }
  }, []);

  return {
    standalone,
    installed,
    canInstall: Boolean(deferredPrompt) && !installed,
    installing,
    networkConsent,
    onboardingOpen,
    onboardingFocus,
    notificationPermission,
    storagePersisted,
    openOnboarding,
    closeOnboarding,
    grantNetworkConsent,
    revokeNetworkConsent,
    requestInstall,
    requestNotifications,
    requestPersistentStorage,
  };
}

export type PwaController = ReturnType<typeof usePwa>;
