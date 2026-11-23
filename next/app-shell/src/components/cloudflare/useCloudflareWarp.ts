import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { queryDns } from "../../api";
import {
  isElectronWarpAvailable,
  settingsBridge,
  warpBridge,
  WarpMode,
  WarpStatus,
} from "../../electronBridge";

const SPLIT_DOMAINS_KEY = "primebypass_warp_split_domains";
const PRIMECORE_BASE = import.meta.env.VITE_API || "http://127.0.0.1:7290";

export interface WarpEndpointCandidate {
  endpoint: string;
  ip: string;
  port: number;
  latency_ms: number | null;
  reachable: boolean;
}

export interface WarpBestEndpoint {
  endpoint: string;
  ip: string;
  port: number;
  latency_ms: number | null;
}

export interface WarpScanResponse {
  best: WarpBestEndpoint | null;
  results: WarpEndpointCandidate[];
}

export interface WarpGeneratedConfig {
  ok: boolean;
  private_key: string;
  public_key: string;
  address_v4: string;
  address_v6: string;
  peer_public_key: string;
  endpoint: string;
  reserved: number[];
  wireguard_conf: string;
  amnezia_conf: string;
  error?: string;
}

export type AwgTunnelMode = "split" | "full" | "proxy";

export interface WarpTunnelTrace {
  ip?: string | null;
  colo?: string | null;
  warp?: string | null;
  loc?: string | null;
  latency_ms?: number | null;
}

export interface WarpTunnelStatus {
  ok?: boolean;
  running: boolean;
  pid?: number | null;
  core_installed: boolean;
  core_path?: string | null;
  mode?: AwgTunnelMode;
  endpoint?: string | null;
  proxy_port?: number | null;
  domains?: string[];
  trace?: WarpTunnelTrace | null;
  ip?: string | null;
  colo?: string | null;
  warp?: string | null;
  message?: string | null;
  error?: string | null;
}

const DEFAULT_AWG_DOMAINS =
  "telegram.org, t.me, web.telegram.org, gemini.google.com, notion.so, linkedin.com";

const MODE_TITLES: Record<WarpMode, string> = {
  warp: "Трафик и DNS (UDP)",
  "warp+doh": "Трафик и DNS (HTTPS)",
  "warp+dot": "Трафик и DNS (TLS)",
  proxy: "Локальный прокси",
  tunnel_only: "Только трафик",
  doh: "Только DNS (HTTPS)",
  dot: "Только DNS (TLS)",
  split: "Раздельный туннель",
};

const DEFAULT_SPLIT_DOMAINS = [
  "gosuslugi.ru",
  "sberbank.ru",
  "vk.com",
  "yandex.ru",
  "ozon.ru",
  "wildberries.ru",
];

function readSavedSplitDomains(): string[] {
  try {
    const raw = localStorage.getItem(SPLIT_DOMAINS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed
          .map((item) => String(item || "").trim())
          .filter((item) => item.length > 0 && !/\.exe$/i.test(item));
      }
    }
  } catch (_) {}
  return DEFAULT_SPLIT_DOMAINS;
}

function writeSavedSplitDomains(domains: string[]) {
  try {
    localStorage.setItem(SPLIT_DOMAINS_KEY, JSON.stringify(domains));
  } catch (_) {}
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
  const [installing, setInstalling] = useState(false);
  const [installProgress, setInstallProgress] = useState<{
    stage: string;
    percent: number;
    label: string;
  } | null>(null);

  const [scanningEndpoints, setScanningEndpoints] = useState(false);
  const [scannedEndpoints, setScannedEndpoints] = useState<WarpEndpointCandidate[]>([]);
  const [bestEndpoint, setBestEndpoint] = useState<WarpBestEndpoint | null>(null);
  const [generatingConfig, setGeneratingConfig] = useState(false);
  const [generatedConfig, setGeneratedConfig] = useState<WarpGeneratedConfig | null>(null);

  const [awgTunnel, setAwgTunnel] = useState<WarpTunnelStatus | null>(null);
  const [awgBusy, setAwgBusy] = useState(false);
  const [awgMode, setAwgMode] = useState<AwgTunnelMode>("split");
  const [awgDomains, setAwgDomains] = useState<string>(DEFAULT_AWG_DOMAINS);
  const [awgTrace, setAwgTrace] = useState<WarpTunnelTrace | null>(null);

  const bridge = useMemo(() => warpBridge(), []);
  const connectTimestampRef = useRef<number | null>(null);
  const splitEditedRef = useRef(false);

  const syncTiming = useCallback((s: WarpStatus) => {
    if (s.connected && !connectTimestampRef.current) {
      connectTimestampRef.current = Date.now();
    } else if (!s.connected) {
      connectTimestampRef.current = null;
      setUptimeSeconds(0);
    }
  }, []);

  const refresh = useCallback(
    async (options?: { skipTrace?: boolean }) => {
      try {
        const s = await bridge.status(options);
        if (!isElectronWarpAvailable() || !s.installed) {
          const savedMode = localStorage.getItem("primebypass_warp_mode") as WarpMode | null;
          if (savedMode && s && !s.installed) {
            s.mode = savedMode;
          }
        } else if (s.mode) {
          try {
            localStorage.setItem("primebypass_warp_mode", s.mode);
          } catch (_) {}
        }

        if (!splitEditedRef.current && s.installed && Array.isArray(s.splitHosts) && s.splitHosts.length > 0) {
          setSplitDomains(s.splitHosts);
          writeSavedSplitDomains(s.splitHosts);
        }

        setStatus((prev) => ({
          ...s,
          trace: s.trace ?? prev?.trace,
          proxyTrace:
            s.proxyTrace ?? (s.mode === "proxy" && s.connected ? prev?.proxyTrace : undefined),
        }));
        syncTiming(s);
      } catch (e) {
        setError(String((e as Error).message));
      } finally {
        setLoading(false);
      }
    },
    [bridge, syncTiming],
  );

  useEffect(() => {
    if (bridge.onInstallProgress) {
      return bridge.onInstallProgress((state) => {
        setInstallProgress(state);
      });
    }
  }, [bridge]);

  useEffect(() => {
    if (!bridge.onStatusChanged) return;
    return bridge.onStatusChanged((next) => {
      setStatus((prev) => ({
        ...(prev || { installed: true, connected: false, mode: "proxy", proxyPort: 40000 }),
        ...next,
        trace: next.trace ?? prev?.trace,
        proxyTrace:
          next.proxyTrace ??
          (next.mode === "proxy" && next.connected ? prev?.proxyTrace : undefined),
      }));
      syncTiming(next);
    });
  }, [bridge, syncTiming]);

  const installWarp = useCallback(async () => {
    if (!bridge.install) return;
    setInstalling(true);
    setError(null);
    setNotice(null);
    setInstallProgress({ stage: "download", percent: 0, label: "Подготовка к скачиванию..." });
    try {
      const res = await bridge.install();
      if (!res.ok) {
        setError(res.error || "Ошибка при установке Cloudflare WARP.");
      } else {
        setNotice("Cloudflare WARP успешно установлен и подключён!");
        await refresh({ skipTrace: true });
        void refresh();
      }
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setInstalling(false);
      setInstallProgress(null);
    }
  }, [bridge, refresh]);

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

  const refreshAwgTunnel = useCallback(async () => {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2500);
    try {
      const response = await fetch(`${PRIMECORE_BASE}/api/warp/tunnel/status`, {
        signal: controller.signal,
      });
      if (!response.ok) return null;
      const data = (await response.json()) as WarpTunnelStatus;
      setAwgTunnel(data);
      if (data.trace) {
        setAwgTrace(data.trace);
      } else if (data.ip || data.colo || data.warp) {
        setAwgTrace({ ip: data.ip, colo: data.colo, warp: data.warp });
      } else if (!data.running) {
        setAwgTrace(null);
      }
      return data;
    } catch {
      setAwgTunnel(null);
      return null;
    } finally {
      clearTimeout(timeout);
    }
  }, []);

  const fetchRustTrace = useCallback(async (proxyPort?: number) => {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4500);
    try {
      const url = proxyPort
        ? `${PRIMECORE_BASE}/api/warp/trace?proxy_port=${encodeURIComponent(proxyPort)}`
        : `${PRIMECORE_BASE}/api/warp/trace`;
      const response = await fetch(url, { signal: controller.signal });
      if (!response.ok) return null;
      const data = (await response.json()) as {
        ok?: boolean;
        ip?: string;
        colo?: string;
        warp?: string;
        loc?: string;
        latency_ms?: number;
      };
      if (!data?.ok) return null;
      const traceObj: WarpTunnelTrace = {
        ip: data.ip ?? null,
        colo: data.colo ?? null,
        warp: data.warp ?? null,
        loc: data.loc ?? null,
        latency_ms: typeof data.latency_ms === "number" ? data.latency_ms : null,
      };
      setAwgTrace(traceObj);
      return traceObj;
    } catch {
      return null;
    } finally {
      clearTimeout(timeout);
    }
  }, []);

  const startAwgTunnel = useCallback(async () => {
    setAwgBusy(true);
    setError(null);
    setNotice(null);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 30000);
    try {
      const domainsList = awgDomains
        .split(/[\s,;]+/)
        .map((item) => item.trim())
        .filter(Boolean);
      const response = await fetch(`${PRIMECORE_BASE}/api/warp/tunnel/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: awgMode,
          domains: domainsList,
          proxy_port: 40000,
        }),
        signal: controller.signal,
      });
      let data: WarpTunnelStatus | null = null;
      try {
        data = (await response.json()) as WarpTunnelStatus;
      } catch {
        data = null;
      }
      if (!response.ok || data?.ok === false) {
        throw new Error(data?.error || `ядро ответило HTTP ${response.status}`);
      }
      const nextTunnel = (await refreshAwgTunnel()) || data;
      const liveTrace =
        awgMode === "proxy" || awgMode === "split"
          ? await fetchRustTrace(40000)
          : await fetchRustTrace();
      if (awgMode === "full") {
        void refresh();
      } else if ((awgMode === "proxy" || awgMode === "split") && liveTrace) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                proxyTrace: {
                  ip: liveTrace.ip || undefined,
                  colo: liveTrace.colo || undefined,
                  warp: liveTrace.warp || undefined,
                  loc: liveTrace.loc || undefined,
                  latency_ms: liveTrace.latency_ms ?? undefined,
                  via_proxy: true,
                  ok: true,
                },
              }
            : prev,
        );
      }
      const endpointText = nextTunnel?.endpoint || data?.endpoint || "";
      const coloText = liveTrace?.colo || nextTunnel?.colo || nextTunnel?.trace?.colo || "";
      const warpText = liveTrace?.warp || nextTunnel?.warp || nextTunnel?.trace?.warp || "";
      setNotice(
        `Туннель AmneziaWG WARP подключён${endpointText ? ` (${endpointText})` : ""}${
          coloText ? ` · узел ${coloText}` : ""
        }${warpText ? ` · WARP: ${String(warpText).toUpperCase()}` : ""}.`,
      );
    } catch (e) {
      const msg = (e as Error).name === "AbortError" ? "превышен таймаут запуска" : (e as Error).message;
      setError(`Не удалось запустить встроенный туннель AmneziaWG WARP: ${msg}`);
    } finally {
      clearTimeout(timeout);
      setAwgBusy(false);
    }
  }, [awgMode, awgDomains, refreshAwgTunnel, fetchRustTrace, refresh]);

  const stopAwgTunnel = useCallback(async () => {
    setAwgBusy(true);
    setError(null);
    setNotice(null);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(`${PRIMECORE_BASE}/api/warp/tunnel/stop`, {
        method: "POST",
        signal: controller.signal,
      });
      let data: { ok?: boolean; error?: string } | null = null;
      try {
        data = (await response.json()) as { ok?: boolean; error?: string };
      } catch {
        data = null;
      }
      if (!response.ok || data?.ok === false) {
        throw new Error(data?.error || `ядро ответило HTTP ${response.status}`);
      }
      setAwgTrace(null);
      await refreshAwgTunnel();
      setNotice("Встроенный туннель AmneziaWG WARP остановлен.");
    } catch (e) {
      const msg = (e as Error).name === "AbortError" ? "превышен таймаут остановки" : (e as Error).message;
      setError(`Не удалось остановить встроенный туннель AmneziaWG WARP: ${msg}`);
    } finally {
      clearTimeout(timeout);
      setAwgBusy(false);
    }
  }, [refreshAwgTunnel]);

  const installAwgCore = useCallback(async () => {
    setAwgBusy(true);
    setError(null);
    setNotice(null);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 60000);
    try {
      const response = await fetch(`${PRIMECORE_BASE}/api/warp/tunnel/install-core`, {
        method: "POST",
        signal: controller.signal,
      });
      let data: WarpTunnelStatus | null = null;
      try {
        data = (await response.json()) as WarpTunnelStatus;
      } catch {
        data = null;
      }
      if (!response.ok || data?.ok === false) {
        throw new Error(data?.error || `ядро ответило HTTP ${response.status}`);
      }
      await refreshAwgTunnel();
      setNotice(data?.message || "Ядро sing-box-lx установлено и готово к работе.");
    } catch (e) {
      const msg = (e as Error).name === "AbortError" ? "превышен таймаут установки ядра" : (e as Error).message;
      setError(`Не удалось установить ядро sing-box-lx: ${msg}`);
    } finally {
      clearTimeout(timeout);
      setAwgBusy(false);
    }
  }, [refreshAwgTunnel]);

  useEffect(() => {
    void refresh();
    void refreshAwgTunnel();
    void probeLatency();
    const timer = setInterval(() => {
      void refresh();
      void refreshAwgTunnel();
      void probeLatency();
    }, 4000);
    return () => clearInterval(timer);
  }, [refresh, refreshAwgTunnel, probeLatency]);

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
      if (!res.ok) {
        setError(res.error ? `Ошибка подключения: ${res.error}` : "Не удалось подключить Cloudflare WARP.");
      } else {
        setNotice("Cloudflare WARP подключён.");
        connectTimestampRef.current = Date.now();
      }
      await refresh({ skipTrace: true });
      void refresh();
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
      if (!res.ok) {
        setError(res.error ? `Ошибка отключения: ${res.error}` : "Не удалось отключить Cloudflare WARP.");
      } else {
        setNotice("Cloudflare WARP отключён.");
        connectTimestampRef.current = null;
        setUptimeSeconds(0);
      }
      await refresh({ skipTrace: true });
      void refresh();
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setBusy(false);
    }
  }, [bridge, refresh]);

  const toggle = useCallback(async () => {
    if (status?.connected || status?.connecting) {
      await disconnect();
    } else {
      await connect();
    }
  }, [status?.connected, status?.connecting, connect, disconnect]);

  const setMode = useCallback(
    async (mode: WarpMode) => {
      setBusy(true);
      setError(null);
      setNotice(null);
      try {
        const res = await bridge.setMode(mode);
        if (!res.ok) {
          setError(
            res.error ? `Не удалось сменить режим: ${res.error}` : "Не удалось сменить режим Cloudflare WARP.",
          );
          return;
        }

        try {
          localStorage.setItem("primebypass_warp_mode", mode);
        } catch (_) {}
        settingsBridge().save({ warpMode: mode }).catch(() => undefined);

        if (mode === "split" && bridge.setSplitTunnel) {
          const splitRes = await bridge.setSplitTunnel({
            enabled: true,
            domains: splitDomains,
            mode: "exclude",
          });
          if (!splitRes.ok) {
            setError(splitRes.error || "Режим включён, но список исключений не применён.");
          } else {
            splitEditedRef.current = false;
            setNotice(`Режим изменён на: ${MODE_TITLES[mode] || mode}`);
          }
        } else {
          setNotice(`Режим изменён на: ${MODE_TITLES[mode] || mode}`);
        }

        await refresh({ skipTrace: true });
        void refresh();
      } catch (e) {
        setError(String((e as Error).message));
      } finally {
        setBusy(false);
      }
    },
    [bridge, refresh, splitDomains],
  );

  const setProtocol = useCallback(
    async (protocol: "MASQUE" | "WireGuard") => {
      if (!bridge.setProtocol) return;
      setBusy(true);
      setError(null);
      setNotice(null);
      try {
        const res = await bridge.setProtocol(protocol);
        if (!res.ok) {
          setError(res.error || `Не удалось переключить протокол на ${protocol}.`);
        } else {
          setNotice(`Протокол туннеля переключён на ${protocol}.`);
          await refresh({ skipTrace: true });
        }
      } catch (e) {
        setError(String((e as Error).message));
      } finally {
        setBusy(false);
      }
    },
    [bridge, refresh],
  );

  const setEndpoint = useCallback(
    async (endpoint: string) => {
      if (!bridge.setEndpoint) return;
      setBusy(true);
      setError(null);
      setNotice(null);
      try {
        const res = await bridge.setEndpoint(endpoint);
        if (!res.ok) {
          setError(res.error || "Не удалось обновить узел подключения WARP.");
        } else {
          const isAuto = !endpoint.trim() || /^(auto|reset|default|none)$/i.test(endpoint.trim());
          setNotice(
            isAuto
              ? "Узел подключения сброшен в режим «Авто»."
              : `Узел подключения WARP установлен: ${endpoint.trim()}`,
          );
          await refresh({ skipTrace: true });
        }
      } catch (e) {
        setError(String((e as Error).message));
      } finally {
        setBusy(false);
      }
    },
    [bridge, refresh],
  );

  const scanEndpoints = useCallback(async () => {
    setScanningEndpoints(true);
    setError(null);
    setNotice(null);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 18000);
    try {
      const response = await fetch(`${PRIMECORE_BASE}/api/warp/scan-endpoints`, {
        method: "POST",
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(`ядро ответило HTTP ${response.status}`);
      }
      const data = (await response.json()) as WarpScanResponse;
      const results = Array.isArray(data.results) ? data.results : [];
      const best = data.best || null;
      setScannedEndpoints(results);
      setBestEndpoint(best);
      const reachableCount = results.filter((r) => r.reachable).length;
      if (best) {
        setNotice(
          `Найдено доступных узлов: ${reachableCount} из ${results.length}. Лучший узел: ${best.endpoint}${
            best.latency_ms ? ` (${best.latency_ms} мс)` : ""
          }.`,
        );
      } else {
        setError("Не удалось найти доступные узлы WARP — проверьте интернет-соединение.");
      }
    } catch (e) {
      const msg = (e as Error).name === "AbortError" ? "превышен таймаут сканирования" : (e as Error).message;
      setError(`Не удалось просканировать узлы через ядро PrimeProxy: ${msg}`);
    } finally {
      clearTimeout(timeout);
      setScanningEndpoints(false);
    }
  }, []);

  const generateConfig = useCallback(
    async (endpointOverride?: string) => {
      setGeneratingConfig(true);
      setError(null);
      setNotice(null);
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 20000);
      try {
        const chosenEndpoint =
          endpointOverride?.trim() ||
          status?.endpoint ||
          bestEndpoint?.endpoint ||
          undefined;
        const response = await fetch(`${PRIMECORE_BASE}/api/warp/generate-config`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(chosenEndpoint ? { endpoint: chosenEndpoint } : {}),
          signal: controller.signal,
        });
        let data: Partial<WarpGeneratedConfig> | null = null;
        try {
          data = (await response.json()) as WarpGeneratedConfig;
        } catch {
          data = null;
        }
        if (!response.ok || !data?.ok) {
          throw new Error(data?.error || `ядро ответило HTTP ${response.status}`);
        }
        const fullData = data as WarpGeneratedConfig;
        setGeneratedConfig(fullData);
        setNotice(`Резервная конфигурация WARP / AmneziaWG создана для узла ${fullData.endpoint}.`);
      } catch (e) {
        const msg = (e as Error).name === "AbortError" ? "превышен таймаут генерации" : (e as Error).message;
        setError(`Не удалось сгенерировать конфиг WARP / AmneziaWG: ${msg}`);
      } finally {
        clearTimeout(timeout);
        setGeneratingConfig(false);
      }
    },
    [status?.endpoint, bestEndpoint?.endpoint],
  );

  const addSplitDomain = useCallback((domain: string): boolean => {
    const trimmed = domain.trim();
    if (!trimmed) return false;

    if (/\.exe$/i.test(trimmed)) {
      setError(
        "Клиент Cloudflare WARP не поддерживает фильтрацию по .exe-файлам. Укажите домен (например, vk.com) или IP/CIDR, либо используйте режим «Локальный прокси» для отдельных программ.",
      );
      return false;
    }

    const normalized = trimmed
      .replace(/^https?:\/\//i, "")
      .split("/")[0]
      .replace(/\.+$/, "")
      .toLowerCase();

    if (!normalized) return false;

    setError(null);
    splitEditedRef.current = true;
    setSplitDomains((prev) => {
      if (prev.includes(normalized)) return prev;
      const next = [...prev, normalized];
      writeSavedSplitDomains(next);
      return next;
    });
    return true;
  }, []);

  const removeSplitDomain = useCallback((domain: string) => {
    splitEditedRef.current = true;
    setSplitDomains((prev) => {
      const next = prev.filter((d) => d !== domain);
      writeSavedSplitDomains(next);
      return next;
    });
  }, []);

  const syncSplitTunnel = useCallback(async () => {
    if (!bridge.setSplitTunnel) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await bridge.setSplitTunnel({
        enabled: true,
        domains: splitDomains,
        mode: "exclude",
      });
      if (!res.ok) {
        setError(res.error || "Не удалось применить список разделённого туннелирования.");
      } else if (res.rejected && res.rejected.length > 0) {
        setError(res.rejected[0].reason);
        setNotice(`Применено правил: ${res.applied?.length ?? 0}`);
        splitEditedRef.current = false;
        await refresh({ skipTrace: true });
      } else {
        setNotice(`Список исключений применён (${res.applied?.length ?? splitDomains.length}).`);
        splitEditedRef.current = false;
        await refresh({ skipTrace: true });
      }
    } catch (e) {
      setError(`Ошибка применения списка: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }, [bridge, splitDomains, refresh]);

  const openDownload = useCallback(async () => {
    await bridge.openDownload();
  }, [bridge]);

  const register = useCallback(async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await bridge.register();
      if (!res.ok) {
        setError(res.error || "Не удалось зарегистрировать клиент Cloudflare WARP.");
      } else {
        setNotice("Успешная перерегистрация клиента Cloudflare WARP.");
        await refresh({ skipTrace: true });
      }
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
    splitMode: status?.splitTunnelMode || "exclude",
    connect,
    disconnect,
    toggle,
    setMode,
    setProtocol,
    setEndpoint,
    scanningEndpoints,
    scannedEndpoints,
    bestEndpoint,
    scanEndpoints,
    generatingConfig,
    generatedConfig,
    generateConfig,
    awgTunnel,
    awgBusy,
    awgMode,
    setAwgMode,
    awgDomains,
    setAwgDomains,
    awgTrace,
    refreshAwgTunnel,
    startAwgTunnel,
    stopAwgTunnel,
    installAwgCore,
    addSplitDomain,
    removeSplitDomain,
    syncSplitTunnel,
    refresh,
    openDownload,
    register,
    installing,
    installProgress,
    installWarp,
  };
}
