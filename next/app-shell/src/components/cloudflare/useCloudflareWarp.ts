import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useWindowVisible } from "../../hooks/useWindowVisible";
import { fetchWarpTunnelStatus, queryDns, startWarpTunnel, stopWarpTunnel } from "../../api";
import { loadExcludedApps, readExcludeGames, saveExcludeGames } from "../bypass/presetCatalog";
import { getApiBase, settingsBridge, WarpMode, WarpStatus } from "../../electronBridge";

const SPLIT_DOMAINS_KEY = "primebypass_warp_split_domains";
const WARP_MODE_KEY = "primebypass_warp_mode";
const WARP_ENDPOINT_KEY = "primebypass_warp_endpoint";
const PRIMECORE_BASE = getApiBase() || import.meta.env.VITE_API || "http://127.0.0.1:7290";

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

export type AwgTunnelMode = "split" | "proxy" | "full";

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
  last_error?: string | null;
}

export const DEFAULT_WARP_DOMAINS: string[] = [
  "telegram.org",
  "t.me",
  "web.telegram.org",
  "gemini.google.com",
  "notion.so",
  "chatgpt.com",
  "openai.com",
  "claude.ai",
  "anthropic.com",
  "instagram.com",
  "cdninstagram.com",
  "facebook.com",
  "fbcdn.net",
  "x.com",
  "twitter.com",
  "twimg.com",
  "linkedin.com",
];

function splitRoutes(entries: string[]) {
  return {
    domains: entries.filter(entry => !/\.exe$/i.test(entry)),
    included_processes: entries.filter(entry => /\.exe$/i.test(entry)),
    excluded_processes: loadExcludedApps().map(app => app.name),
  };
}

function readSavedSplitDomains(): string[] {
  try {
    const raw = localStorage.getItem(SPLIT_DOMAINS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed
          .map((item) => String(item || "").trim())
          .filter((item) => item.length > 0);
      }
    }
  } catch (_) {}
  return DEFAULT_WARP_DOMAINS;
}

function writeSavedSplitDomains(domains: string[]) {
  try {
    localStorage.setItem(SPLIT_DOMAINS_KEY, JSON.stringify(domains));
  } catch (_) {}
}

function readSavedMode(): AwgTunnelMode {
  try {
    const m = localStorage.getItem(WARP_MODE_KEY);
    if (m === "full" || m === "proxy" || m === "split") return m;
  } catch (_) {}
  return "split";
}

function readSavedEndpoint(): string {
  try {
    return localStorage.getItem(WARP_ENDPOINT_KEY) || "auto";
  } catch (_) {}
  return "auto";
}

export async function toggleSavedWarp(autostart = false) {
  const current = await fetchWarpTunnelStatus();
  if (!current.ok) throw new Error(current.error || "Не удалось получить состояние WARP.");
  if (current.running) {
    if (!autostart) {
      await stopWarpTunnel();
    }
    return;
  }
  const endpoint = readSavedEndpoint();
  await startWarpTunnel({
    mode: readSavedMode(), ...splitRoutes(readSavedSplitDomains()), proxy_port: 40000,
    endpoint: endpoint === "auto" ? undefined : endpoint, game_filter: readExcludeGames(),
  });
}

export function useCloudflareWarp() {
  const visible = useWindowVisible();
  const [awgTunnel, setAwgTunnel] = useState<WarpTunnelStatus | null>(null);
  const [awgBusy, setAwgBusy] = useState(false);
  const [awgMode, setAwgModeState] = useState<AwgTunnelMode>(readSavedMode);
  const [splitDomains, setSplitDomains] = useState<string[]>(readSavedSplitDomains);
  const [selectedEndpoint, setSelectedEndpointState] = useState<string>(readSavedEndpoint);
  const [gameFilter, setGameFilter] = useState<boolean>(readExcludeGames);
  const [awgTrace, setAwgTrace] = useState<WarpTunnelTrace | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [dnsLatencyMs, setDnsLatencyMs] = useState<number | null>(null);
  const [uptimeSeconds, setUptimeSeconds] = useState(0);

  const [scanningEndpoints, setScanningEndpoints] = useState(false);
  const [scannedEndpoints, setScannedEndpoints] = useState<WarpEndpointCandidate[]>([]);
  const [bestEndpoint, setBestEndpoint] = useState<WarpBestEndpoint | null>(null);

  const [generatingConfig, setGeneratingConfig] = useState(false);
  const [generatedConfig, setGeneratedConfig] = useState<WarpGeneratedConfig | null>(null);

  const connectTimestampRef = useRef<number | null>(null);
  const statusRevision = useRef(0);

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

  const refreshAwgTunnel = useCallback(async () => {
    const revision = ++statusRevision.current;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2500);
    try {
      const response = await fetch(`${PRIMECORE_BASE}/api/warp/tunnel/status`, {
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = (await response.json()) as WarpTunnelStatus;
      if (revision !== statusRevision.current) return null;
      if (data.ok === false) throw new Error(data.error || "Статус туннеля недоступен.");
      setAwgTunnel(data);
      if (data.running && data.mode) setAwgModeState(data.mode);
      if (!data.running && connectTimestampRef.current) setNotice(null);
      if (data.trace) {
        setAwgTrace(data.trace);
      } else if (data.ip || data.colo || data.warp) {
        setAwgTrace((prev) => ({
          ip: data.ip || prev?.ip || null,
          colo: data.colo || prev?.colo || null,
          warp: data.warp || prev?.warp || null,
          loc: prev?.loc || null,
          latency_ms: prev?.latency_ms ?? null,
        }));
      } else if (!data.running) {
        setAwgTrace(null);
      }
      if (data.running && !connectTimestampRef.current) {
        connectTimestampRef.current = Date.now();
      } else if (!data.running) {
        connectTimestampRef.current = null;
        setUptimeSeconds(0);
      }
      return data;
    } catch {
      if (revision !== statusRevision.current) return null;
      setAwgTunnel(null);
      setAwgTrace(null);
      setNotice(null);
      return null;
    } finally {
      clearTimeout(timeout);
      setLoading(false);
    }
  }, []);

  const startAwgTunnel = useCallback(
    async (
      overrideMode?: AwgTunnelMode,
      overrideEndpoint?: string,
      overrideGameFilter?: boolean,
      domainsList = splitDomains,
    ) => {
      setAwgBusy(true);
      setError(null);
      setNotice(null);
      const targetMode = overrideMode || awgMode;
      const endpointVal = overrideEndpoint !== undefined ? overrideEndpoint : selectedEndpoint;
      const endpointParam = endpointVal && endpointVal !== "auto" ? endpointVal : undefined;
      const gfVal = overrideGameFilter !== undefined ? overrideGameFilter : gameFilter;

      try {
        const data = await startWarpTunnel({
          mode: targetMode,
          ...splitRoutes(domainsList),
          proxy_port: 40000,
          endpoint: endpointParam,
          game_filter: Boolean(gfVal),
        });

        connectTimestampRef.current = Date.now();
        const confirmed = await refreshAwgTunnel();
        if (!confirmed) return;
        if (!confirmed.running) throw new Error(confirmed.last_error || "Туннель завершился сразу после запуска.");
        void fetchRustTrace(40000);

        const epLabel = data?.endpoint || endpointVal || "Cloudflare";
        setNotice(
          `Встроенный Cloudflare WARP успешно подключён (${
            targetMode === "split"
              ? "Раздельный туннель"
              : targetMode === "proxy"
                ? "SOCKS5 127.0.0.1:40000"
                : "Полный туннель"
          }) · ${epLabel}.`,
        );
      } catch (e) {
        const msg =
          (e as Error).name === "TimeoutError"
            ? "превышен таймаут подключения"
            : (e as Error).message;
        setError(`Не удалось подключить встроенный туннель WARP: ${msg}`);
      } finally {
        setAwgBusy(false);
      }
    },
    [awgMode, selectedEndpoint, splitDomains, gameFilter, refreshAwgTunnel, fetchRustTrace],
  );

  const stopAwgTunnel = useCallback(async () => {
    setAwgBusy(true);
    setError(null);
    setNotice(null);
    try {
      await stopWarpTunnel();
      const confirmed = await refreshAwgTunnel();
      if (!confirmed) return;
      if (confirmed.running) throw new Error("Туннель всё ещё работает.");
      setNotice("Встроенный Cloudflare WARP отключён.");
    } catch (e) {
      const msg =
        (e as Error).name === "TimeoutError"
          ? "превышен таймаут остановки"
          : (e as Error).message;
      setError(`Не удалось остановить встроенный туннель WARP: ${msg}`);
    } finally {
      setAwgBusy(false);
    }
  }, [refreshAwgTunnel]);

  const toggle = useCallback(async () => {
    if (awgBusy) return;
    if (awgTunnel?.running) {
      await stopAwgTunnel();
    } else {
      await startAwgTunnel();
    }
  }, [awgTunnel?.running, awgBusy, stopAwgTunnel, startAwgTunnel]);

  const setAwgMode = useCallback(
    (mode: AwgTunnelMode) => {
      setAwgModeState(mode);
      try {
        localStorage.setItem(WARP_MODE_KEY, mode);
      } catch (_) {}
      if (awgTunnel?.running) {
        void startAwgTunnel(mode);
      }
    },
    [awgTunnel?.running, startAwgTunnel],
  );

  const setEndpoint = useCallback(
    async (endpoint: string) => {
      setSelectedEndpointState(endpoint);
      try {
        localStorage.setItem(WARP_ENDPOINT_KEY, endpoint);
      } catch (_) {}
      if (awgTunnel?.running) {
        await startAwgTunnel(undefined, endpoint);
      }
    },
    [awgTunnel?.running, startAwgTunnel],
  );

  const addSplitDomain = useCallback(
    (domain: string): boolean => {
      const entry = domain.trim();
      const process = /\.exe$/i.test(entry);
      if (process && (entry.length <= 4 || entry.length > 255 || /[\\/:*?"<>|]/.test(entry))) {
        setError("Укажите имя приложения без пути, например Telegram.exe.");
        return false;
      }
      if (process && loadExcludedApps().some(app => app.name.toLowerCase() === entry.toLowerCase())) {
        setError("Сначала удалите приложение из исключений обхода.");
        return false;
      }
      const clean = process ? entry : entry.toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
      if (!clean || splitDomains.some(item => item.toLowerCase() === clean.toLowerCase())) return false;
      setError(null);
      const next = [...splitDomains, clean];
      setSplitDomains(next);
      writeSavedSplitDomains(next);
      if (awgTunnel?.running && awgMode === "split") {
        void startAwgTunnel(undefined, undefined, undefined, next);
      }
      return true;
    },
    [splitDomains, awgTunnel?.running, awgMode, startAwgTunnel],
  );

  const removeSplitDomain = useCallback(
    (domain: string) => {
      const next = splitDomains.filter((d) => d !== domain);
      if (!next.length) {
        setError("В раздельном режиме нужен домен или приложение.");
        return;
      }
      setError(null);
      setSplitDomains(next);
      writeSavedSplitDomains(next);
      if (awgTunnel?.running && awgMode === "split") {
        void startAwgTunnel(undefined, undefined, undefined, next);
      }
    },
    [splitDomains, awgTunnel?.running, awgMode, startAwgTunnel],
  );

  const toggleGameFilter = useCallback(async () => {
    const next = !gameFilter;
    try {
      const result = await settingsBridge().save({ excludeGames: next });
      if (!result.ok) throw new Error(result.error || "Не удалось сохранить игровой фильтр.");
      saveExcludeGames(next);
      window.dispatchEvent(new CustomEvent("pp:settings-changed", { detail: { excludeGames: next } }));
      if (awgTunnel?.running) await startAwgTunnel(undefined, undefined, next);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [gameFilter, awgTunnel?.running, startAwgTunnel]);

  useEffect(() => {
    const handleSettingsChanged = (e: Event) => {
      const detail = (e as CustomEvent)?.detail;
      if (detail && typeof detail.excludeGames === "boolean") {
        setGameFilter(detail.excludeGames);
      }
    };
    window.addEventListener("pp:settings-changed", handleSettingsChanged);
    return () => window.removeEventListener("pp:settings-changed", handleSettingsChanged);
  }, []);

  const resetSplitDefaults = useCallback(() => {
    setSplitDomains(DEFAULT_WARP_DOMAINS);
    writeSavedSplitDomains(DEFAULT_WARP_DOMAINS);
    if (awgTunnel?.running && awgMode === "split") {
      void startAwgTunnel(undefined, undefined, undefined, DEFAULT_WARP_DOMAINS);
    }
  }, [awgTunnel?.running, awgMode, startAwgTunnel]);

  const scanEndpoints = useCallback(async () => {
    setScanningEndpoints(true);
    setError(null);
    setNotice(null);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch(`${PRIMECORE_BASE}/api/warp/scan-endpoints`, {
        method: "POST",
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = (await response.json()) as WarpScanResponse;
      setScannedEndpoints(data.results || []);
      setBestEndpoint(data.best || null);
      if (data.best) {
        setNotice(
          `Сканирование завершено: лучший узел ${data.best.endpoint} (${data.best.latency_ms ?? "—"} мс).`,
        );
      }
    } catch (e) {
      setError(`Ошибка сканирования узлов WARP: ${(e as Error).message}`);
    } finally {
      clearTimeout(timeout);
      setScanningEndpoints(false);
    }
  }, []);

  const generateConfig = useCallback(async () => {
    setGeneratingConfig(true);
    setError(null);
    setNotice(null);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(`${PRIMECORE_BASE}/api/warp/generate-config`, {
        method: "POST",
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = (await response.json()) as WarpGeneratedConfig;
      setGeneratedConfig(data);
      if (data.ok) {
        setNotice("Конфигурация AmneziaWG / WireGuard успешно сгенерирована через Curve25519.");
      } else {
        setError(data.error || "Не удалось сгенерировать конфигурацию.");
      }
    } catch (e) {
      setError(`Ошибка генерации конфигурации WARP: ${(e as Error).message}`);
    } finally {
      clearTimeout(timeout);
      setGeneratingConfig(false);
    }
  }, []);

  const probeLatency = useCallback(async () => {
    try {
      const res = await queryDns("cloudflare.com", "1.1.1.1");
      setDnsLatencyMs(res.ok && typeof res.ms === "number" ? res.ms : null);
    } catch {
      setDnsLatencyMs(null);
    }
  }, []);

  useEffect(() => {
    if (awgBusy || !visible) return;
    void refreshAwgTunnel();
    void probeLatency();
    const timer = setInterval(refreshAwgTunnel, 4000);
    const latency = setInterval(probeLatency, 15000);
    return () => {
      statusRevision.current++;
      clearInterval(timer);
      clearInterval(latency);
    };
  }, [awgBusy, visible, refreshAwgTunnel, probeLatency]);

  useEffect(() => {
    if (!awgTunnel?.running || !visible) return;
    const interval = setInterval(() => {
      if (connectTimestampRef.current) {
        setUptimeSeconds(Math.floor((Date.now() - connectTimestampRef.current) / 1000));
      }
    }, 1000);
    return () => clearInterval(interval);
  }, [awgTunnel?.running, visible]);

  const isConnected = Boolean(awgTunnel?.running);
  const isConnecting = Boolean(awgBusy && !isConnected);

  const status: WarpStatus = useMemo(
    () => ({
      installed: true,
      connected: isConnected,
      connecting: isConnecting,
      mode: (awgMode === "proxy" ? "proxy" : awgMode === "full" ? "warp" : "split") as WarpMode,
      protocol: "wireguard",
      endpoint: awgTunnel?.endpoint || (selectedEndpoint !== "auto" ? selectedEndpoint : "Авто"),
      proxyPort: 40000,
      proxyListening: isConnected,
      trace: awgTrace
        ? {
            ip: awgTrace.ip || undefined,
            colo: awgTrace.colo || undefined,
            warp: awgTrace.warp || undefined,
            loc: awgTrace.loc || undefined,
            latency_ms: awgTrace.latency_ms ?? undefined,
          }
        : undefined,
      proxyTrace:
        isConnected && awgTrace
          ? {
              ip: awgTrace.ip || undefined,
              colo: awgTrace.colo || undefined,
              warp: awgTrace.warp || undefined,
              loc: awgTrace.loc || undefined,
              latency_ms: awgTrace.latency_ms ?? undefined,
              via_proxy: true,
              ok: true,
            }
          : undefined,
    }),
    [isConnected, isConnecting, awgMode, awgTunnel?.endpoint, selectedEndpoint, awgTrace],
  );

  return {
    status,
    loading,
    busy: awgBusy,
    error: error || (!loading && !awgTunnel ? "Не удалось получить состояние WARP. Проверяю связь с ядром…" : awgTunnel?.last_error),
    notice: !error && awgTunnel && !awgTunnel.last_error ? notice : null,
    latencyMs: awgTrace?.latency_ms ?? dnsLatencyMs,
    uptimeSeconds,
    splitDomains,
    scanningEndpoints,
    scannedEndpoints,
    bestEndpoint,
    generatingConfig,
    generatedConfig,
    awgTunnel,
    awgBusy,
    awgMode,
    awgDomains: splitDomains.join(", "),
    awgTrace,
    selectedEndpoint,
    gameFilter,
    toggleGameFilter,
    toggle,
    connect: startAwgTunnel,
    disconnect: stopAwgTunnel,
    setMode: (mode: WarpMode) => {
      const mapped: AwgTunnelMode =
        mode === "proxy" ? "proxy" : mode === "warp" || mode === "tunnel_only" ? "full" : "split";
      setAwgMode(mapped);
      return Promise.resolve();
    },
    setAwgMode,
    setEndpoint,
    addSplitDomain,
    removeSplitDomain,
    resetSplitDefaults,
    scanEndpoints,
    generateConfig,
    startAwgTunnel,
    stopAwgTunnel,
    installAwgCore: async () => {
      await refreshAwgTunnel();
    },
    refresh: refreshAwgTunnel,
    refreshAwgTunnel,
  };
}
