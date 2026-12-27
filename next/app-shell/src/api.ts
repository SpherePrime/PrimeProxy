import { createHostsQueue, limitConcurrency } from "./hostsQueue";
import { getApiBase, requestAdmin } from "./electronBridge";

// Адрес Rust-ядра (sidecar primecore-server).
const BASE = getApiBase() || import.meta.env.VITE_API || "http://127.0.0.1:7290";

export const API = BASE;

/**
 * Живо ли ядро: `GET /health`.
 *
 * Ответ нужен панели, чтобы показывать настоящее состояние связи, а не
 * декоративную точку. Таймаут короткий — проверка идёт в фоне по таймеру.
 */
export async function fetchHealth(): Promise<boolean> {
  try {
    const response = await fetch(`${BASE}/health`, {
      signal: AbortSignal.timeout(2500),
    });
    if (!response.ok) return false;
    const health = await response.json();
    return health?.service === "primecore-server" && health.status === "ok";
  } catch (_) {
    return false;
  }
}

export interface ProviderData {
  desc?: string;
  icon?: string;
  color?: string;
  dnssec?: boolean;
  status?: string;
  doh?: string;
  dot?: string;
  local_proxy?: string;
  ipv4?: string[];
  ipv6?: string[];
}

export interface Providers {
  [group: string]: { [name: string]: ProviderData };
}

export interface ServerCard {
  server: string;
  status: string;
  note: string;
  best: string;
}

export interface Verdict {
  kind: string;
  detail: string;
}

export interface ServerCheckResponse {
  text: string;
  verdict: Verdict;
  cards: ServerCard[];
}

// Порядок и подписи групп — как в python-странице (provider_grid).
export const GROUP_ORDER = ["Шифрованные", "Популярные", "Безопасные", "Малоизвестные", "Для ИИ"] as const;

export const GROUP_TITLES: Record<string, string> = {
  Шифрованные: "Шифрованные",
  Популярные: "Популярные",
  Безопасные: "Безопасные",
  Малоизвестные: "Малоизвестные",
  "Для ИИ": "Для ИИ",
};

// Фильтры страницы — как в python (_filter_title).
export const FILTERS = [
  { key: "all", title: "Все" },
  { key: "blocked", title: "Блокируются" },
  { key: "at_risk", title: "В зоне риска" },
] as const;

export async function fetchProviders(): Promise<Providers> {
  const response = await fetch(`${BASE}/api/dns/providers`, { signal: AbortSignal.timeout(8000) });
  if (!response.ok) throw await errorFrom(response);
  const body = await response.json();
  return body.providers;
}

export async function fetchServerCheck(domain: string): Promise<ServerCheckResponse> {
  const response = await fetch(`${BASE}/api/dns/server_check?domain=${encodeURIComponent(domain)}`);
  if (!response.ok) throw new Error(`сервер ответил ${response.status}`);
  return response.json();
}

// ---------------------------------------------------------------------------
// Обход (nfqws2/zapret2) — контракт /api/ws/*.
// ---------------------------------------------------------------------------

export interface PresetInfo {
  name: string;
  description: string;
  targets?: string[];
  strategy?: boolean;
}

// `GET /api/ws/privilege` — состояние прав администратора на стороне ядра.
export interface PrivilegeInfo {
  granted: boolean;
  needs_prompt: boolean;
  helper: string[];
  sock?: string;
}

export interface WsPresetPlan {
  exe: string;
  args: string[];
  cwd: string;
  pidfile: string;
}

export interface WsPresetDetail {
  text: string;
  stripped: string;
  plan: WsPresetPlan;
}

export type HostlistMode = "none" | "hostlist" | "autohostlist";

export interface WsSelection {
  names: string[];
  system_wide?: boolean;
  excluded_domains?: string[];
  custom_sites?: { name: string; domains: string[] }[];
}

export interface WsStatus {
  system_wide?: boolean;
  excluded_domains?: string[];
  custom_sites?: WsSelection["custom_sites"];
  hostlist_mode?: HostlistMode;
  game_filter?: boolean;
  running: boolean;
  pid: number | null;
  preset: string | null;
  names?: string[] | null;
  qnum: number | null;
  root: boolean | null;
  privilege_error?: string;
  /** Платформа ядра: `windows`, `linux`, … — от неё зависит текст и поля. */
  platform?: string;
  /** Движок обхода: `winws2` на Windows, `nfqws2` на unix. */
  engine?: string;
}

export interface WsLogs {
  lines: string[];
  total: number;
  dropped: number;
}

export interface WsStartResult {
  ok: boolean;
  pid: number;
  names: string[];
}

// Ошибка старта: помимо сообщения может нести «хвост» вывода dry-run.
export class WsStartError extends Error {
  tail?: string;
  constructor(message: string, readonly status: number, tail?: string) {
    super(message);
    this.name = "WsStartError";
    this.tail = tail;
  }
}

// Читает {"error":"..."} из тела ошибки, иначе — статус ответа.
async function errorFrom(response: Response): Promise<Error> {
  try {
    const body = await response.json();
    if (body && typeof body.error === "string") return new Error(body.error);
    if (body && typeof body.last_error === "string") return new Error(body.last_error);
    if (body && typeof body.message === "string") return new Error(body.message);
  } catch (_) {
    // тело не json — покажем просто статус
  }
  return new Error(`сервер ответил ${response.status}`);
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${BASE}${path}`, init);
  if (!response.ok) throw await errorFrom(response);
  return response.json() as Promise<T>;
}

export async function fetchPresets(): Promise<PresetInfo[]> {
  const response = await fetch(`${BASE}/api/ws/presets`, { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw await errorFrom(response);
  const body = await response.json();
  return body.presets ?? [];
}

// Состояние прав: запрашивается один раз при монтировании страницы.
export async function fetchPrivilege(): Promise<PrivilegeInfo> {
  const response = await fetch(`${BASE}/api/ws/privilege`, { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

// Выдача прав через pkexec — на экране появляется системный диалог пароля.
// Диалог может висеть долго, поэтому таймаут щедрый (90 с).
export async function grantPrivilege(): Promise<{ ok: boolean; helper?: string[] }> {
  const response = await fetch(`${BASE}/api/ws/privilege/grant`, {
    method: "POST",
    signal: AbortSignal.timeout(90_000),
  });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

export async function fetchPreset(name: string): Promise<WsPresetDetail> {
  const response = await fetch(`${BASE}/api/ws/preset?name=${encodeURIComponent(name)}`);
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

export async function startWs(
  selection: WsSelection,
  qnum: number,
  hostlistMode: HostlistMode,
  gameFilter?: boolean,
): Promise<WsStartResult> {
  const response = await fetch(`${BASE}/api/ws/start`, {
    signal: AbortSignal.timeout(35000),
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      names: selection.names,
      custom_sites: selection.custom_sites,
      system_wide: selection.system_wide,
      excluded_domains: selection.excluded_domains,
      qnum,
      hostlist_mode: selection.system_wide ? "none" : hostlistMode,
      game_filter: Boolean(gameFilter),
    }),
  });
  if (!response.ok) {
    let message = `сервер ответил ${response.status}`;
    let tail: string | undefined;
    try {
      const body = await response.json();
      if (typeof body.error === "string") message = body.error;
      if (typeof body.tail === "string") tail = body.tail;
    } catch (_) {
      // тело не json — покажем просто статус
    }
    throw new WsStartError(message, response.status, tail);
  }
  const data = await response.json();
  if (!data.ok || !Number.isInteger(data.pid)) throw new WsStartError(data.error || "Ядро не подтвердило запуск движка.", response.status);
  return data;
}

export async function stopWs(pid?: number): Promise<{ ok: boolean }> {
  const response = await fetch(`${BASE}/api/ws/stop${pid === undefined ? "" : `?pid=${pid}`}`, { method: "POST", signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw await errorFrom(response);
  const data = await response.json();
  if (!data.ok) throw new Error(data.error || "Ядро не подтвердило остановку движка.");
  return data;
}

export async function fetchWsStatus(): Promise<WsStatus> {
  const response = await fetch(`${BASE}/api/ws/status`, { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

export async function fetchWsLogs(since: number): Promise<WsLogs> {
  const response = await fetch(`${BASE}/api/ws/logs?since=${since}`, { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

// ---------------------------------------------------------------------------
// Проверка доступности сайтов (/api/check/*).
// ---------------------------------------------------------------------------

export type SiteStatus = "ok" | "blocked" | "slow";

export interface SiteCheckResult {
  domain: string;
  status: SiteStatus;
  detail: string;
  ms: number | null;
}

export interface CheckSitesStatus {
  started_at: number | null;
  done: boolean;
  results: SiteCheckResult[];
}

// Запуск фоновой проверки: сервер сам опрашивает домены, статус — по /status.
export async function fetchCheckSites(
  domains: string[],
  options?: { timeoutMs?: number; attempts?: number },
): Promise<{ ok: boolean; count: number; started_at: number }> {
  const payload: { domains: string[]; timeout_ms?: number; attempts?: number } = { domains };
  if (typeof options?.timeoutMs === "number") payload.timeout_ms = options.timeoutMs;
  if (typeof options?.attempts === "number") payload.attempts = options.attempts;
  const response = await fetch(`${BASE}/api/check/sites`, {
    signal: AbortSignal.timeout(8000),
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!response.ok) throw await errorFrom(response);
  const result = await response.json();
  if (!result.ok) throw new Error(result.error || "Ядро не подтвердило запуск проверки.");
  return result;
}

export async function probeSites(
  domains: string[],
  options: { timeoutMs?: number; attempts?: number; finishBatch?: boolean } = {},
  progress?: (results: SiteCheckResult[]) => void,
  signal?: AbortSignal,
): Promise<SiteCheckResult[]> {
  const results: SiteCheckResult[] = [];
  const unique = [...new Set(domains)];
  const batchSize = 64;
  for (let offset = 0; offset < unique.length; offset += batchSize) {
    signal?.throwIfAborted();
    const batch = unique.slice(offset, offset + batchSize);
    const job = await fetchCheckSites(batch, options);
    const interval = options.timeoutMs ? 300 : 1000;
    const limit = options.timeoutMs ? 48000 : 120000;
    const deadline = Date.now() + limit;
    for (;;) {
      await new Promise((resolve) => setTimeout(resolve, interval));
      if (!options.finishBatch) signal?.throwIfAborted();
      const check = await fetchCheckStatus();
      if (check.started_at !== job.started_at) throw new Error("Уже начата другая проверка сайтов.");
      if (check.done) {
        const byDomain = new Map(check.results.map((item) => [item.domain.toLowerCase(), item]));
        for (const domain of batch) {
          const item = byDomain.get(domain.toLowerCase());
          if (!item || (item.status !== "blocked" && !Number.isFinite(item.ms))) {
            throw new Error(`Нет результата проверки для ${domain}.`);
          }
          results.push({ ...item, domain });
        }
        progress?.([...results]);
        break;
      }
      if (Date.now() > deadline) throw new Error(`Проверка не завершилась за ${limit / 1000} с.`);
      progress?.([...results, ...check.results]);
    }
  }
  return results;
}

export async function fetchCheckStatus(): Promise<CheckSitesStatus> {
  const response = await fetch(`${BASE}/api/check/sites/status`, { signal: AbortSignal.timeout(8000) });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

// ---------------------------------------------------------------------------
// DNS: текущие серверы, проба запроса, установка на интерфейс.
// ---------------------------------------------------------------------------

export interface DohEntry {
  server: string;
  url: string;
}

export interface DnsCurrent {
  system: Array<{ server: string; kind: string }>;
  /** Известные DoH-серверы: пара «адрес + шаблон запроса». */
  doh: DohEntry[];
  interface?: string | null;
}

export async function fetchDnsCurrent(): Promise<DnsCurrent> {
  const response = await fetch(`${BASE}/api/dns/current`, { signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

export interface DnsQueryResult {
  ok: boolean;
  addresses?: string[];
  ms?: number;
  error?: string;
}

const dnsSlot = limitConcurrency(4);
export function queryDns(domain: string, server: string): Promise<DnsQueryResult> {
  return dnsSlot(() => runDnsQuery(domain, server));
}

async function runDnsQuery(domain: string, server: string): Promise<DnsQueryResult> {
  const response = await fetch(`${BASE}/api/dns/query`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain, server }),
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

// 409 — нет прав (нужен polkit), 500 — ошибка применения на интерфейсе.
export class DnsSetError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "DnsSetError";
    this.status = status;
  }
}

export async function setDns(servers: string[], ifname = "", reset = false): Promise<{ ok: boolean }> {
  const response = await fetch(`${BASE}/api/dns/set`, {
    signal: AbortSignal.timeout(30000),
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ servers, ifname: ifname || undefined, reset }),
  });
  if (!response.ok) {
    const cause = await errorFrom(response);
    throw new DnsSetError(cause.message, response.status);
  }
  const data = await response.json();
  if (!data.ok) throw new Error(data.error || "Ядро не подтвердило изменение DNS.");
  return data;
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Telegram: локальный прокси (SOCKS5 → WSS к фронту Cloudflare).
// ---------------------------------------------------------------------------

export interface TgNetwork {
  name: string;
  ip: string;
  phone_ip?: string;
}

export async function fetchTgNetworks(): Promise<TgNetwork[]> {
  const response = await fetch(`${BASE}/api/tg/proxy/networks`, { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

export interface TgProxyStatus {
  lan: TgNetwork | null;
  phone: [string, "rejected" | "check" | "incomplete" | "invalid" | "routing" | "unavailable" | "no_reply" | "disconnected"] | null;
  phone_active: number;
  devices?: { ip: string; last_stage: NonNullable<TgProxyStatus["phone"]>[1] | "forwarding"; forwarding_connections: number }[];
  firewall_available?: boolean;
  firewall_enabled?: boolean;
  configured: boolean;
  host: string;
  port: number;
  running: boolean;
  domain: string;
  front: string | null;
  started_at: number | null;
  connections: number;
  active: number;
  bytes_up: number;
  bytes_down: number;
  last_front: string;
  last_error: string;
  /** Ссылка MTProto для Telegram. */
  link: string;
  saved_at: number | null;
}

export async function fetchTgProxy(): Promise<TgProxyStatus> {
  const response = await fetch(`${BASE}/api/tg/proxy`, { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

export async function startTgProxy(
  host: string,
  port: number,
  domain: string,
  lanIp?: string,
  phoneIp?: string,
): Promise<Pick<TgProxyStatus, "running" | "host" | "port" | "front" | "link">> {
  const response = await fetch(`${BASE}/api/tg/proxy/start`, {
    signal: AbortSignal.timeout(10000),
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ host, port, domain, lan_ip: lanIp, phone_ip: lanIp ? phoneIp : undefined }),
  });
  if (!response.ok) throw await errorFrom(response);
  const data = await response.json();
  if (!data.ok || !data.running) throw new Error(data.error || "Прокси Telegram не запустился.");
  return data;
}

export async function saveTgSecret(secret?: string): Promise<void> {
  await request("/api/tg/proxy/secret", {
    method: "POST",
    signal: AbortSignal.timeout(5000),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ secret }),
  });
}

export async function setTgFirewall(enabled: boolean): Promise<void> {
  await request("/api/tg/proxy/firewall", {
    method: "POST",
    signal: AbortSignal.timeout(20000),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
}

export async function stopTgProxy(): Promise<{ ok: boolean; stopped: boolean; firewall_error?: string }> {
  const response = await fetch(`${BASE}/api/tg/proxy/stop`, { method: "POST", signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw await errorFrom(response);
  const data = await response.json();
  if (!data.ok || data.running) throw new Error(data.error || "Прокси Telegram не остановился.");
  return data;
}

export interface TgWorkerData {
  code: string;
  dns: string;
  path: string;
}

/** Код воркера и DNS-записи для своего домена Cloudflare. */
export async function fetchTgWorker(): Promise<TgWorkerData> {
  const response = await fetch(`${BASE}/api/tg/proxy/worker`);
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

// Разблокировка (файл hosts), анализ лога, каталог фейков.
// ---------------------------------------------------------------------------

export interface HostsFileResponse {
  path: string;
  content: string | null;
  managed_rows: [string, string][];
  blocked_count: number;
  error?: string;
}

export async function fetchHostsFile(): Promise<HostsFileResponse> {
  const response = await fetch(`${BASE}/api/hosts/file`, { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

export interface HostsApplyResponse {
  ok: boolean;
  path: string;
  managed_rows: [string, string][];
  dropped: string[];
  blocked_count: number;
}

export class HostsPermissionError extends Error {}

export const updateHosts = createHostsQueue(fetchHostsFile, applyHosts);

async function applyHosts(
  rows: [string, string][],
  previous: [string, string][],
): Promise<HostsApplyResponse> {
  const response = await fetch(`${BASE}/api/hosts/apply`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ rows, allow_ipv6: true, expected_rows: previous }),
    signal: AbortSignal.timeout(15000),
  });
  if (response.status === 403) throw new HostsPermissionError((await errorFrom(response)).message);
  if (!response.ok) throw await errorFrom(response);
  const data = await response.json();
  if (!data.ok) throw new Error(data.error || "Ядро не подтвердило запись hosts.");
  return data;
}

export interface LogAnalyzeResponse {
  summary: {
    lines: number;
    profiles: { id: number; name: string }[];
    hostlists: { path: string; hosts: number }[];
    ipsets: { path: string; subnets: number }[];
    packets_total: number;
    connections_total: number;
    positive_checks_total: number;
    unparsed_blocks: number;
    unrecognized_packet_lines: number;
  };
  connections: Array<{
    proto: string;
    remote_ip: string;
    remote_port: number;
    hostname: string;
    l7proto: string;
    profiles: string[];
    packets_total: number;
    packets_out: number;
    packets_in: number;
    verdicts: { kind: string; count: number }[];
    positive_lists: string[];
  }>;
  file_path?: string;
  file_bytes?: number;
}

export async function analyzeLogText(content: string): Promise<LogAnalyzeResponse> {
  const response = await fetch(`${BASE}/api/logs/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ content }),
  });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

export async function analyzeLogFile(path: string): Promise<LogAnalyzeResponse> {
  const response = await fetch(`${BASE}/api/logs/analyze_file`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ path }),
  });
  if (!response.ok) throw await errorFrom(response);
  return response.json();
}

// ---------------------------------------------------------------------------
// Системные списки запущенных приложений и установленных игр (/api/system/*).
// ---------------------------------------------------------------------------

export interface RunningAppInfo {
  name: string;
  pid: number;
  title: string;
  is_game: boolean;
}

export interface InstalledGameInfo {
  id: string;
  name: string;
  source: string;
  exe_hint: string;
}

export async function fetchRunningApps(): Promise<RunningAppInfo[]> {
  const response = await fetch(`${BASE}/api/system/running-apps`);
  if (!response.ok) throw await errorFrom(response);
  const body = await response.json();
  return body.apps ?? [];
}

export async function fetchInstalledGames(): Promise<InstalledGameInfo[]> {
  const response = await fetch(`${BASE}/api/system/installed-games`);
  if (!response.ok) throw await errorFrom(response);
  const body = await response.json();
  return body.games ?? [];
}

// ---------------------------------------------------------------------------
// Глубокая диагностика CDN, Bufferbloat и игровой пинг.
// ---------------------------------------------------------------------------

export interface DeepSiteResult {
  domain: string;
  role: string;
  status: SiteStatus;
  latency_ms: number | null;
  http_code: number | null;
  error: string | null;
}

export interface DeepSiteResponse {
  ok: boolean;
  target: string;
  main_domain: string;
  results: DeepSiteResult[];
  summary: {
    ok: number;
    slow: number;
    blocked: number;
  };
  error?: string;
}

export interface BufferbloatResponse {
  ok: boolean;
  idle_ping_ms: number | null;
  loaded_ping_ms: number | null;
  delta_ms: number | null;
  idle_jitter_ms: number;
  loaded_jitter_ms: number;
  packet_loss_pct: number;
  download_mbps: number;
  grade: string;
  diagnosis: string;
  error?: string;
}

export interface GameRegionInfo {
  id: string;
  name: string;
  city: string;
  host: string;
  latency_ms: number | null;
  reachable: boolean;
}

export interface GameRegionsResponse {
  ok: boolean;
  regions: GameRegionInfo[];
  error?: string;
}

export async function checkDeepSite(target: string): Promise<DeepSiteResponse> {
  return request<DeepSiteResponse>("/api/check/deep-site", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target }),
  });
}

export async function runBufferbloatCheck(): Promise<BufferbloatResponse> {
  return request<BufferbloatResponse>("/api/check/bufferbloat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
}

export async function fetchGameRegions(): Promise<GameRegionsResponse> {
  return request<GameRegionsResponse>("/api/system/game-regions");
}

// ---------------------------------------------------------------------------
// Встроенный туннель AmneziaWG WARP (sing-box-lx, /api/warp/tunnel/*).
// ---------------------------------------------------------------------------

export interface WarpTunnelStatus {
  ok: boolean;
  running: boolean;
  pid?: number | null;
  mode?: "split" | "full" | "proxy" | string;
  domains?: string[];
  included_processes?: string[];
  endpoint?: string | null;
  proxy_port?: number;
  core_installed?: boolean;
  core_path?: string | null;
  last_error?: string | null;
  trace?: { ok: boolean; warp?: string; ip?: string; colo?: string; latency_ms?: number } | null;
  error?: string;
}

export async function fetchWarpTunnelStatus(): Promise<WarpTunnelStatus> {
  return request<WarpTunnelStatus>("/api/warp/tunnel/status", { signal: AbortSignal.timeout(3000) });
}

export async function installWarpTunnelCore(): Promise<{
  ok: boolean;
  core_path?: string;
  version?: string;
  error?: string;
}> {
  return request("/api/warp/tunnel/install-core", { method: "POST" });
}

export async function startWarpTunnel(opts: {
  mode?: "split" | "full" | "proxy";
  domains?: string[];
  game_filter?: boolean;
  included_processes?: string[];
  excluded_processes?: string[];
  proxy_port?: number;
  endpoint?: string;
}): Promise<WarpTunnelStatus> {
  if (opts.mode !== "proxy") {
    const status = await fetchWsStatus();
    if (status.platform === "windows") {
      if (status.root === null) throw new Error(status.privilege_error || "Не удалось определить права ядра.");
      if (!status.root && !(await requestAdmin())) throw new Error("После перезапуска включите WARP ещё раз.");
    }
  }
  const result = await request<WarpTunnelStatus>("/api/warp/tunnel/start", {
    signal: AbortSignal.timeout(75000),
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(opts),
  });
  if (!result.ok || !result.running) throw new Error(result.error || result.last_error || "Туннель не запустился.");
  return result;
}

export async function stopWarpTunnel(): Promise<WarpTunnelStatus> {
  const result = await request<WarpTunnelStatus>("/api/warp/tunnel/stop", {
    method: "POST",
    signal: AbortSignal.timeout(10000),
  });
  if (!result.ok || result.running) throw new Error(result.error || "Не удалось остановить WARP.");
  return result;
}

