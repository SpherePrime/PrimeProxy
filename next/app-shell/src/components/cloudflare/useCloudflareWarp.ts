import { useCallback, useEffect, useRef, useState } from "react";
import { queryDns } from "../../api";
import { settingsBridge, warpBridge, WarpStatus } from "../../electronBridge";

const SPLIT_DOMAINS_KEY = "primebypass_warp_split_domains";
const SPLIT_MODE_KEY = "primebypass_warp_split_mode";

const DEFAULT_SPLIT_DOMAINS = [
  "youtube.com",
  "googlevideo.com",
  "discord.com",
  "discordapp.com",
  "twitter.com",
  "x.com",
  "instagram.com",
  "t.me",
  "telegram.org",
  "rutracker.org",
];

function readSavedSplitDomains(): string[] {
  try {
    const raw = localStorage.getItem(SPLIT_DOMAINS_KEY);
    if (raw) return JSON.parse(raw);
  } catch (_) {}
  return DEFAULT_SPLIT_DOMAINS;
}

function readSavedSplitMode(): "include" | "exclude" {
  try {
    const raw = localStorage.getItem(SPLIT_MODE_KEY);
    if (raw === "exclude") return "exclude";
  } catch (_) {}
  return "include";
}

export function useCloudflareWarp() {
  const [status, setStatus] = useState<WarpStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [uptimeSeconds, setUptimeSeconds] = useState(0);
  const [splitDomains, setSplitDomains] = useState<string[]>(readSavedSplitDomains);
  const [splitMode, setSplitMode] = useState<"include" | "exclude">(readSavedSplitMode);
  const [installing, setInstalling] = useState(false);
  const [installProgress, setInstallProgress] = useState<{ stage: string; percent: number; label: string } | null>(null);

  const bridge = warpBridge();
  const connectTimestampRef = useRef<number | null>(null);

  const refresh = useCallback(async () => {
    try {
      const s = await bridge.status();
      const savedMode = localStorage.getItem("primebypass_warp_mode") as WarpStatus["mode"] | null;
      if (savedMode && s) {
        s.mode = savedMode;
      }
      setStatus(s);
      if (s.connected && !connectTimestampRef.current) {
        connectTimestampRef.current = Date.now();
      } else if (!s.connected) {
        connectTimestampRef.current = null;
        setUptimeSeconds(0);
      }
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setLoading(false);
    }
  }, [bridge]);

  useEffect(() => {
    if (bridge.onInstallProgress) {
      const unsub = bridge.onInstallProgress((state) => {
        setInstallProgress(state);
      });
      return unsub;
    }
  }, [bridge]);

  const installWarp = useCallback(async () => {
    if (!bridge.install) return;
    setInstalling(true);
    setError(null);
    setInstallProgress({ stage: "download", percent: 0, label: "Подготовка к скачиванию..." });
    try {
      const res = await bridge.install();
      if (!res.ok) {
        setError(res.error || "Ошибка при установке Cloudflare WARP.");
      } else {
        setNotice("Cloudflare WARP успешно установлен и подключён!");
        await refresh();
      }
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setInstalling(false);
      setInstallProgress(null);
    }
  }, [bridge, refresh]);

  // Замер пинга до Cloudflare (1.1.1.1)
  const probeLatency = useCallback(async () => {
    try {
      const res = await queryDns("cloudflare.com", "1.1.1.1");
      if (res.ok && typeof res.ms === "number") {
        setLatencyMs(res.ms);
      }
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void refresh();
    void probeLatency();
    const timer = setInterval(() => {
      void refresh();
      void probeLatency();
    }, 4000);
    return () => clearInterval(timer);
  }, [refresh, probeLatency]);

  // Таймер аптайма соединения
  useEffect(() => {
    if (!status?.connected) return;
    const interval = setInterval(() => {
      if (connectTimestampRef.current) {
        setUptimeSeconds(Math.floor((Date.now() - connectTimestampRef.current) / 1000));
      }
    }, 1000);
    return () => clearInterval(interval);
  }, [status?.connected]);

  const connect = useCallback(async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await bridge.connect();
      if (!res.ok && res.error) {
        setError(`Ошибка подключения: ${res.error}`);
      } else {
        setNotice("Cloudflare WARP подключён.");
        connectTimestampRef.current = Date.now();
      }
      await refresh();
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setBusy(false);
    }
  }, [bridge, refresh]);

  const disconnect = useCallback(async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await bridge.disconnect();
      if (!res.ok && res.error) {
        setError(`Ошибка отключения: ${res.error}`);
      } else {
        setNotice("Cloudflare WARP отключён.");
        connectTimestampRef.current = null;
        setUptimeSeconds(0);
      }
      await refresh();
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setBusy(false);
    }
  }, [bridge, refresh]);

  const toggle = useCallback(async () => {
    if (status?.connected) {
      await disconnect();
    } else {
      await connect();
    }
  }, [status?.connected, connect, disconnect]);

  const setMode = useCallback(
    async (mode: "warp" | "proxy" | "doh" | "split") => {
      setBusy(true);
      setError(null);
      try {
        localStorage.setItem("primebypass_warp_mode", mode);
        settingsBridge().save({ warpMode: mode }).catch(() => undefined);
        const res = await bridge.setMode(mode);
        if (!res.ok && res.error) {
          setError(`Не удалось сменить режим: ${res.error}`);
        } else {
          const titles: Record<string, string> = {
            proxy: "SOCKS5 Прокси",
            doh: "DoH (1.1.1.1)",
            warp: "Полный туннель WARP",
            split: "Разделённое туннелирование",
          };
          setNotice(`Режим изменён на: ${titles[mode] || mode}`);
        }
        if (mode === "split" && bridge.setSplitTunnel) {
          await bridge.setSplitTunnel({
            enabled: true,
            domains: splitDomains,
            mode: splitMode,
          });
        }
        await refresh();
      } catch (e) {
        setError(String((e as Error).message));
      } finally {
        setBusy(false);
      }
    },
    [bridge, refresh, splitDomains, splitMode],
  );

  const addSplitDomain = useCallback((domain: string) => {
    const clean = domain.trim().toLowerCase();
    if (!clean) return;
    setSplitDomains((prev) => {
      if (prev.includes(clean)) return prev;
      const next = [...prev, clean];
      try {
        localStorage.setItem(SPLIT_DOMAINS_KEY, JSON.stringify(next));
      } catch (_) {}
      return next;
    });
  }, []);

  const removeSplitDomain = useCallback((domain: string) => {
    setSplitDomains((prev) => {
      const next = prev.filter((d) => d !== domain);
      try {
        localStorage.setItem(SPLIT_DOMAINS_KEY, JSON.stringify(next));
      } catch (_) {}
      return next;
    });
  }, []);

  const changeSplitMode = useCallback((m: "include" | "exclude") => {
    setSplitMode(m);
    try {
      localStorage.setItem(SPLIT_MODE_KEY, m);
    } catch (_) {}
  }, []);

  const syncSplitTunnel = useCallback(async () => {
    if (!bridge.setSplitTunnel) return;
    setBusy(true);
    try {
      await bridge.setSplitTunnel({
        enabled: status?.mode === "split",
        domains: splitDomains,
        mode: splitMode,
      });
      setNotice("Список разделённого туннелирования применён.");
    } catch (e) {
      setError(`Ошибка применения списка: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }, [bridge, status?.mode, splitDomains, splitMode]);

  const openDownload = useCallback(async () => {
    await bridge.openDownload();
  }, [bridge]);

  const register = useCallback(async () => {
    setBusy(true);
    try {
      const res = await bridge.register();
      if (res.ok) {
        setNotice("Успешная регистрация нового клиента Cloudflare WARP.");
      } else {
        setError(res.error || "Не удалось зарегистрировать клиент.");
      }
      await refresh();
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setBusy(false);
    }
  }, [bridge, refresh]);

  return {
    status,
    loading,
    busy,
    error,
    notice,
    latencyMs,
    uptimeSeconds,
    splitDomains,
    splitMode,
    connect,
    disconnect,
    toggle,
    setMode,
    addSplitDomain,
    removeSplitDomain,
    changeSplitMode,
    syncSplitTunnel,
    refresh,
    openDownload,
    register,
    installing,
    installProgress,
    installWarp,
  };
}
