export interface ElevationResult {
  ok: boolean;
  already?: boolean;
  error?: string;
}

interface ElevationBridge {
  restricted: boolean;
  request: (options?: { autostart?: boolean }) => Promise<ElevationResult>;
  takeAutostart: () => Promise<boolean>;
  onToggleWarp: (callback: () => void) => () => void;
  showFailure: () => void;
  refreshTray: () => void;
  onStartBypass: (callback: () => void) => () => void;
}

export interface FileFilter {
  name: string;
  extensions: string[];
}

export type WarpMode =
  | "warp"
  | "warp+doh"
  | "warp+dot"
  | "proxy"
  | "tunnel_only"
  | "doh"
  | "dot"
  | "split";

export interface AppSettings {
  autostart: boolean;
  startMinimized: boolean;
  autoBypass: boolean;
  autoTelegram: boolean;
  autoWarp: boolean;
  excludeGames?: boolean;
  checkIntervalMinutes: number;
  warpMode?: WarpMode;
}

export interface CheckUpdateResult {
  ok: boolean;
  currentVersion: string;
  updateAvailable: boolean;
  message: string;
}

export interface SettingsBridge {
  backgroundStarted?: boolean;
  rememberBypass?: (pid: number | null) => Promise<void>;
  get: () => Promise<AppSettings>;
  save: (patch: Partial<AppSettings>) => Promise<{ ok: boolean; settings: AppSettings; error?: string }>;
  checkUpdates: () => Promise<CheckUpdateResult>;
}

interface FilesBridge {
  pick: (options?: { title?: string; filters?: FileFilter[] }) => Promise<string | null>;
  open: (target: string) => Promise<{ ok: boolean; error?: string }>;
  reveal: (target: string) => Promise<{ ok: boolean }>;
}

export interface WarpTrace {
  ip?: string;
  colo?: string;
  loc?: string;
  warp?: string;
  ts?: string;
  tls?: string;
  http?: string;
}

export interface WarpProxyTrace extends WarpTrace {
  latency_ms?: number;
  via_proxy?: boolean;
  ok?: boolean;
}

export interface WarpStatus {
  installed: boolean;
  connected: boolean;
  connecting?: boolean;
  unable?: boolean;
  mode: WarpMode;
  proxyPort: number;
  proxyListening?: boolean;
  protocol?: "masque" | "wireguard";
  endpoint?: string | null;
  splitTunnelMode?: "include" | "exclude";
  splitHosts?: string[];
  reason?: string;
  registrationMissing?: boolean;
  trace?: WarpTrace;
  proxyTrace?: WarpProxyTrace;
  message?: string;
  error?: string;
}

export interface WarpInstallProgress {
  stage: string;
  percent: number;
  label: string;
}

export interface WarpSplitTunnelResult {
  ok: boolean;
  error?: string;
  applied?: string[];
  rejected?: Array<{ value: string; reason: string }>;
}

export interface WarpBridge {
  status: (options?: { skipTrace?: boolean }) => Promise<WarpStatus>;
  connect: () => Promise<{ ok: boolean; error?: string; status?: WarpStatus }>;
  disconnect: () => Promise<{ ok: boolean; error?: string }>;
  setMode: (mode: WarpMode) => Promise<{ ok: boolean; error?: string }>;
  setEndpoint?: (endpoint: string) => Promise<{ ok: boolean; error?: string }>;
  setSplitTunnel?: (options: { enabled: boolean; domains: string[]; mode?: "include" | "exclude" }) => Promise<WarpSplitTunnelResult>;
  setProtocol?: (protocol: "MASQUE" | "WireGuard") => Promise<{ ok: boolean; error?: string }>;
  install?: () => Promise<{ ok: boolean; error?: string }>;
  onInstallProgress?: (callback: (state: WarpInstallProgress) => void) => () => void;
  onStatusChanged?: (callback: (status: WarpStatus) => void) => () => void;
  register: () => Promise<{ ok: boolean; error?: string }>;
  openDownload: () => Promise<void>;
}

interface ShellApi {
  apiBase?: string;
  elevation?: ElevationBridge;
  files?: FilesBridge;
  settings?: SettingsBridge;
  warp?: WarpBridge;
}

function shellApi(): ShellApi | undefined {
  return (window as unknown as { electronAPI?: ShellApi }).electronAPI;
}

export function elevationBridge(): ElevationBridge | undefined {
  return shellApi()?.elevation;
}

export async function requestAdmin(autostart = false): Promise<boolean> {
  const bridge = elevationBridge();
  if (!bridge) throw new Error("Запустите PrimeBypass от имени администратора.");
  const result = await bridge.request({ autostart });
  if (!result.ok) throw new Error(result.error || "Windows не предоставила права администратора.");
  return Boolean(result.already);
}

export function filesBridge(): FilesBridge | undefined {
  return shellApi()?.files;
}

export function getApiBase(): string | undefined {
  return shellApi()?.apiBase;
}

const LOCAL_STORAGE_SETTINGS_KEY = "primebypass_settings";

const defaultSettings: AppSettings = {
  autostart: false,
  startMinimized: true,
  autoBypass: false,
  autoTelegram: false,
  autoWarp: false,
  excludeGames: false,
  checkIntervalMinutes: 60,
};

function readLocalSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(LOCAL_STORAGE_SETTINGS_KEY);
    if (raw) return { ...defaultSettings, ...JSON.parse(raw) };
  } catch (_) {}
  return defaultSettings;
}

function writeLocalSettings(s: AppSettings) {
  localStorage.setItem(LOCAL_STORAGE_SETTINGS_KEY, JSON.stringify(s));
}

export function settingsBridge(): SettingsBridge {
  const electronSettings = shellApi()?.settings;
  if (electronSettings) return electronSettings;

  return {
    get: async () => readLocalSettings(),
    save: async (patch) => {
      const next = { ...readLocalSettings(), ...patch };
      writeLocalSettings(next);
      return { ok: true, settings: next };
    },
    checkUpdates: async () => ({
      ok: false,
      currentVersion: "0.1.0",
      updateAvailable: false,
      message: "Проверка обновлений в браузере недоступна.",
    }),
  };
}

export function fileName(path: string): string {
  return path.split(/[\\/]/).pop() || path;
}

let mockWarpConnected = false;
let mockWarpMode: WarpMode = "proxy";
let mockWarpProtocol: "masque" | "wireguard" = "masque";
let mockWarpEndpoint: string | null = null;
let mockSplitHosts: string[] = [];
let mockLastTrace: WarpTrace | undefined;
let mockLastProxyTrace: WarpProxyTrace | undefined;
let mockWarpBridgeSingleton: WarpBridge | null = null;

export function isElectronWarpAvailable(): boolean {
  return Boolean(shellApi()?.warp);
}

export function warpBridge(): WarpBridge {
  const electronWarp = shellApi()?.warp;
  if (electronWarp) return electronWarp;

  if (mockWarpBridgeSingleton) return mockWarpBridgeSingleton;

  mockWarpBridgeSingleton = {
    status: async (options) => {
      if (!options?.skipTrace) {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 3000);
        try {
          const res = await fetch("https://www.cloudflare.com/cdn-cgi/trace", {
            signal: controller.signal,
          });
          if (res.ok) {
            const text = await res.text();
            const parsed: WarpTrace = {};
            for (const line of text.split("\n")) {
              const idx = line.indexOf("=");
              if (idx > 0) {
                const k = line.slice(0, idx).trim() as keyof WarpTrace;
                parsed[k] = line.slice(idx + 1).trim();
              }
            }
            mockLastTrace = parsed;
          }
        } catch {
          // ignore trace errors or timeouts in browser mock
        } finally {
          clearTimeout(timeout);
        }

        if (mockWarpMode === "proxy" && mockWarpConnected) {
          const proxyController = new AbortController();
          const proxyTimeout = setTimeout(() => proxyController.abort(), 2500);
          try {
            const coreBase = getApiBase() || import.meta.env.VITE_API || "http://127.0.0.1:7290";
            const pRes = await fetch(`${coreBase}/api/warp/trace?proxy_port=40000`, {
              signal: proxyController.signal,
            });
            if (pRes.ok) {
              const pData = await pRes.json();
              if (pData && pData.ok) {
                mockLastProxyTrace = {
                  ip: pData.ip || undefined,
                  colo: pData.colo || undefined,
                  warp: pData.warp || undefined,
                  loc: pData.loc || undefined,
                  latency_ms: typeof pData.latency_ms === "number" ? pData.latency_ms : undefined,
                  via_proxy: Boolean(pData.via_proxy),
                  ok: true,
                };
              }
            }
          } catch {
            mockLastProxyTrace = undefined;
          } finally {
            clearTimeout(proxyTimeout);
          }
        } else {
          mockLastProxyTrace = undefined;
        }
      }

      return {
        installed: true,
        connected: mockWarpConnected,
        connecting: false,
        mode: mockWarpMode,
        proxyPort: 40000,
        proxyListening: mockWarpConnected && mockWarpMode === "proxy",
        protocol: mockWarpProtocol,
        endpoint: mockWarpEndpoint,
        splitTunnelMode: "exclude",
        splitHosts: mockSplitHosts,
        trace: mockLastTrace,
        proxyTrace: mockLastProxyTrace,
      };
    },
    connect: async () => {
      mockWarpConnected = true;
      return { ok: true };
    },
    disconnect: async () => {
      mockWarpConnected = false;
      mockLastProxyTrace = undefined;
      return { ok: true };
    },
    setMode: async (mode) => {
      mockWarpMode = mode;
      if (mode !== "split") {
        mockSplitHosts = [];
      }
      return { ok: true };
    },
    setEndpoint: async (endpoint) => {
      const trimmed = String(endpoint || "").trim();
      if (!trimmed || /^(auto|reset|default|none)$/i.test(trimmed)) {
        mockWarpEndpoint = null;
      } else {
        mockWarpEndpoint = trimmed;
      }
      return { ok: true };
    },
    setSplitTunnel: async ({ enabled, domains }) => {
      if (!enabled) {
        mockSplitHosts = [];
        return { ok: true, applied: [], rejected: [] };
      }
      const rejected = domains
        .filter((d) => /\.exe$/i.test(d.trim()))
        .map((value) => ({
          value,
          reason: "Клиент Cloudflare WARP не поддерживает .exe-файлы в раздельном туннеле.",
        }));
      const valid = domains.filter((d) => d.trim() && !/\.exe$/i.test(d.trim()));
      if (domains.length > 0 && valid.length === 0 && rejected.length > 0) {
        return { ok: false, error: rejected[0].reason, applied: [], rejected };
      }
      mockSplitHosts = valid;
      return { ok: true, applied: valid, rejected };
    },
    setProtocol: async (protocol) => {
      mockWarpProtocol = protocol.toLowerCase() === "wireguard" ? "wireguard" : "masque";
      return { ok: true };
    },
    install: async () => {
      mockWarpConnected = true;
      return { ok: true };
    },
    register: async () => ({ ok: true }),
    openDownload: async () => {
      window.open("https://1.1.1.1/", "_blank");
    },
  };

  return mockWarpBridgeSingleton;
}

