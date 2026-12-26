import { queryDns } from "../../api";

export type DnsProviderId =
  | "auto"
  | "cloudflare"
  | "google"
  | "quad9"
  | "adguard"
  | "warp"
  | "system";

export interface DnsProviderDef {
  id: DnsProviderId;
  label: string;
  serverIp: string;
  desc: string;
}

export const DNS_PROVIDERS: DnsProviderDef[] = [
  {
    id: "auto",
    label: "Авто (лучший)",
    serverIp: "1.1.1.1",
    desc: "Автоматический выбор DNS с минимальным пингом",
  },
  {
    id: "cloudflare",
    label: "Cloudflare (1.1.1.1)",
    serverIp: "1.1.1.1",
    desc: "Быстрый глобальный DNS с защитой приватности",
  },
  {
    id: "google",
    label: "Google (8.8.8.8)",
    serverIp: "8.8.8.8",
    desc: "Надёжный Google Public DNS",
  },
  {
    id: "quad9",
    label: "Quad9 (9.9.9.9)",
    serverIp: "9.9.9.9",
    desc: "Защищённый DNS от зловредных узлов",
  },
  {
    id: "adguard",
    label: "AdGuard (94.140.14.14)",
    serverIp: "94.140.14.14",
    desc: "AdGuard DNS с блокировкой рекламы",
  },
  {
    id: "warp",
    label: "Cloudflare WARP (DoH)",
    serverIp: "1.1.1.1",
    desc: "Шифрованный DNS внутри туннеля WARP (без подмены hosts)",
  },
  {
    id: "system",
    label: "Системный (Провайдер)",
    serverIp: "",
    desc: "Штатный DNS сетевого адаптера без вмешательства",
  },
];

/**
 * Проверяет, что IPv4-адрес является публичным и не относится к заглушкам провайдера
 * или локальным/зарезервированным сетям (0.0.0.0, 127.*, 10.*, 192.168.*, 169.254.*, 172.16..31.*).
 */
export function isValidPublicIpv4(ip: string): boolean {
  const trimmed = ip.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 4) return false;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
    nums.push(n);
  }
  const [a, b] = nums;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a >= 224) return false;
  return true;
}

export interface TargetDnsState {
  providerId: DnsProviderId;
  lastResolvedIp?: string;
  resolvedBy?: DnsProviderId;
  lastLatencyMs?: number;
  lastTested?: number;
  status?: "ok" | "slow" | "failed";
}

const STORAGE_KEY = "pb_target_dns_map";

export function loadTargetDnsMap(): Record<string, TargetDnsState> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    return JSON.parse(raw) as Record<string, TargetDnsState>;
  } catch {
    return {};
  }
}

export function saveTargetDns(target: string, state: TargetDnsState): void {
  try {
    const map = loadTargetDnsMap();
    map[target] = state;
    localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore storage quota
  }
}

export function getTargetDnsState(
  target: string,
  map: Record<string, TargetDnsState>
): TargetDnsState {
  return map[target] || { providerId: "auto", status: "ok" };
}

/**
 * Опрашивает указанный DNS-провайдер для первого доступного домена сервиса,
 * замеряет задержку и извлекает чистый IP.
 */
export async function resolveTargetDns(
  target: string,
  providerId: DnsProviderId,
  domains: string[]
): Promise<TargetDnsState> {
  const domain = domains[0] || `${target.toLowerCase()}.com`;

  if (providerId === "system") {
    // Для системного не подменяем IP — трафик идёт через стандартный резолвер
    const state: TargetDnsState = {
      providerId: "system",
      lastTested: Date.now(),
      status: "ok",
    };
    saveTargetDns(target, state);
    return state;
  }

  if (providerId === "warp") {
    // Для WARP DoH DNS резолвится внутри туннеля WARP, локальная запись hosts очищается
    const state: TargetDnsState = {
      providerId: "warp",
      lastTested: Date.now(),
      status: "ok",
    };
    saveTargetDns(target, state);
    return state;
  }

  // Если выбран auto — тестируем кандидатов
  if (providerId === "auto") {
    const benchmark = await benchmarkAllDnsForDomains(domains);
    const state: TargetDnsState = {
      providerId: "auto",
      lastResolvedIp: benchmark.state.lastResolvedIp,
      resolvedBy: benchmark.bestProvider,
      lastLatencyMs: benchmark.state.lastLatencyMs,
      lastTested: Date.now(),
      status: benchmark.state.status,
    };
    saveTargetDns(target, state);
    return state;
  }

  const def = DNS_PROVIDERS.find((p) => p.id === providerId);
  const serverIp = def?.serverIp || "1.1.1.1";

  try {
    const res = await queryDns(domain, serverIp);
    const latency = res.ms;
    const ip = (res.addresses || []).find(isValidPublicIpv4);
    const ok = res.ok && Boolean(ip);

    const state: TargetDnsState = {
      providerId,
      lastResolvedIp: ip,
      lastLatencyMs: latency,
      lastTested: Date.now(),
      status: !ok ? "failed" : (latency ?? 0) > 120 ? "slow" : "ok",
    };
    saveTargetDns(target, state);
    return state;
  } catch {
    const fallbackState: TargetDnsState = {
      providerId,
      lastTested: Date.now(),
      status: "failed",
    };
    saveTargetDns(target, fallbackState);
    return fallbackState;
  }
}

/**
 * Тестирует кандидатов DNS (Cloudflare, Google, Quad9, AdGuard)
 * и возвращает победителя по минимальной задержке.
 */
export async function benchmarkAllDnsForDomains(
  domains: string[]
): Promise<{ bestProvider: DnsProviderId; state: TargetDnsState }> {
  const domain = domains[0] || "cloudflare.com";
  const candidates = DNS_PROVIDERS.filter(
    (p) => p.id !== "auto" && p.id !== "system" && p.id !== "warp" && p.serverIp
  );

  let bestProvider: DnsProviderId = "cloudflare";
  let minLatency = 99999;
  let resolvedIp: string | undefined;

  const probes = await Promise.all(
    candidates.map(async (candidate) => {
      try {
        const res = await queryDns(domain, candidate.serverIp);
        const ip = (res.addresses || []).find(isValidPublicIpv4);
        if (res.ok && typeof res.ms === "number" && ip) {
          return {
            id: candidate.id,
            ms: res.ms,
            ip,
          };
        }
      } catch {
        // ignore provider failure
      }
      return null;
    }),
  );

  for (const probe of probes) {
    if (probe && probe.ms < minLatency) {
      minLatency = probe.ms;
      bestProvider = probe.id;
      resolvedIp = probe.ip;
    }
  }

  return {
    bestProvider,
    state: {
      providerId: bestProvider,
      lastResolvedIp: resolvedIp,
      lastLatencyMs: minLatency < 90000 ? minLatency : undefined,
      lastTested: Date.now(),
      status: minLatency < 90000 ? (minLatency > 120 ? "slow" : "ok") : "failed",
    },
  };
}

export async function resolveHostsRows(domains: string[], state?: TargetDnsState) {
  const provider = state?.resolvedBy ?? state?.providerId ?? "cloudflare";
  const server = DNS_PROVIDERS.find((item) => item.id === provider)?.serverIp || "1.1.1.1";
  const rows = new Map<string, string | null>();
  await Promise.all(domains.map(async (domain, index) => {
    const known = index === 0 ? state?.lastResolvedIp : undefined;
    if (known && isValidPublicIpv4(known)) {
      rows.set(domain, known);
      return;
    }
    const result = await queryDns(domain, server).catch(() => null);
    const ip = result?.ok && result.addresses?.find(isValidPublicIpv4);
    if (ip) rows.set(domain, ip);
  }));
  return rows;
}
