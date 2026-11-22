export interface ElevationResult {
  ok: boolean;
  already?: boolean;
  error?: string;
}

interface ElevationBridge {
  request: (options?: { autostart?: boolean }) => Promise<ElevationResult>;
  takeAutostart: () => Promise<boolean>;
}

export interface FileFilter {
  name: string;
  extensions: string[];
}

export interface AppSettings {
  autostart: boolean;
  startMinimized: boolean;
  autoBypass: boolean;
  autoTelegram: boolean;
  autoWarp: boolean;
  checkIntervalMinutes: number;
  warpMode?: "warp" | "proxy" | "doh" | "split";
}

export interface CheckUpdateResult {
  ok: boolean;
  currentVersion: string;
  updateAvailable: boolean;
  message: string;
}

export interface SettingsBridge {
  get: () => Promise<AppSettings>;
  save: (patch: Partial<AppSettings>) => Promise<{ ok: boolean; settings: AppSettings }>;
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

export interface WarpStatus {
  installed: boolean;
  connected: boolean;
  connecting?: boolean;
  mode: "warp" | "proxy" | "doh" | "split";
  proxyPort: number;
  trace?: WarpTrace;
  message?: string;
  error?: string;
}

export interface WarpInstallProgress {
  stage: string;
  percent: number;
  label: string;
}

export interface WarpBridge {
  status: () => Promise<WarpStatus>;
  connect: () => Promise<{ ok: boolean; error?: string }>;
  disconnect: () => Promise<{ ok: boolean; error?: string }>;
  setMode: (mode: "warp" | "proxy" | "doh" | "split") => Promise<{ ok: boolean; error?: string }>;
  setSplitTunnel?: (options: { enabled: boolean; domains: string[]; mode?: "include" | "exclude" }) => Promise<{ ok: boolean; error?: string }>;
  install?: () => Promise<{ ok: boolean; error?: string }>;
  onInstallProgress?: (callback: (state: WarpInstallProgress) => void) => () => void;
  register: () => Promise<{ ok: boolean; error?: string }>;
  openDownload: () => Promise<void>;
}

interface ShellApi {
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

export function filesBridge(): FilesBridge | undefined {
  return shellApi()?.files;
}

const LOCAL_STORAGE_SETTINGS_KEY = "primebypass_settings";

const defaultSettings: AppSettings = {
  autostart: false,
  startMinimized: false,
  autoBypass: false,
  autoTelegram: false,
  autoWarp: false,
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
  try {
    localStorage.setItem(LOCAL_STORAGE_SETTINGS_KEY, JSON.stringify(s));
  } catch (_) {}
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
      ok: true,
      currentVersion: "0.1.0",
      updateAvailable: false,
      message: "У вас установлена последняя версия PrimeBypass.",
    }),
  };
}

export function fileName(path: string): string {
  return path.split(/[\\/]/).pop() || path;
}

let mockWarpConnected = false;
let mockWarpMode: "warp" | "proxy" | "doh" | "split" = "proxy";

export function warpBridge(): WarpBridge {
  const electronWarp = shellApi()?.warp;
  if (electronWarp) return electronWarp;

  return {
    status: async () => {
      try {
        const res = await fetch("https://www.cloudflare.com/cdn-cgi/trace");
        const text = await res.text();
        const trace: WarpTrace = {};
        for (const line of text.split("\n")) {
          const idx = line.indexOf("=");
          if (idx > 0) {
            const k = line.slice(0, idx).trim() as keyof WarpTrace;
            trace[k] = line.slice(idx + 1).trim();
          }
        }
        const isWarp = trace.warp?.toLowerCase() === "on";
        return {
          installed: true,
          connected: isWarp || mockWarpConnected,
          mode: mockWarpMode,
          proxyPort: 40000,
          trace,
        };
      } catch {
        return {
          installed: true,
          connected: mockWarpConnected,
          mode: mockWarpMode,
          proxyPort: 40000,
        };
      }
    },
    connect: async () => {
      mockWarpConnected = true;
      return { ok: true };
    },
    disconnect: async () => {
      mockWarpConnected = false;
      return { ok: true };
    },
    setMode: async (mode) => {
      mockWarpMode = mode;
      return { ok: true };
    },
    setSplitTunnel: async () => ({ ok: true }),
    install: async () => {
      mockWarpConnected = true;
      return { ok: true };
    },
    register: async () => ({ ok: true }),
    openDownload: async () => {
      window.open("https://1.1.1.1/", "_blank");
    },
  };
}

