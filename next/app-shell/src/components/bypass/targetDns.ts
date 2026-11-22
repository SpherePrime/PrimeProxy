import { queryDns } from "../../api";

export type DnsProviderId =
  | "auto"
  | "cloudflare"
  | "google"
  | "quad9"
  | "adguard"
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
    id: "system",
    label: "Системный (Провайдер)",
    serverIp: "",
    desc: "Штатный DNS сетевого адаптера без вмешательства",
  },
];

export interface TargetDnsState {
  providerId: DnsProviderId;
  lastResolvedIp?: string;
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
      lastLatencyMs: 12,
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
    const latency = typeof res.ms === "number" ? res.ms : 45;
    const ip = res.addresses && res.addresses.length > 0 ? res.addresses[0] : undefined;
    const ok = res.ok && Boolean(ip);

    const state: TargetDnsState = {
      providerId,
      lastResolvedIp: ip,
      lastLatencyMs: latency,
      lastTested: Date.now(),
      status: !ok ? "failed" : latency > 120 ? "slow" : "ok",
    };
    saveTargetDns(target, state);
    return state;
  } catch {
    const fallbackState: TargetDnsState = {
      providerId,
      lastLatencyMs: 999,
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
    (p) => p.id !== "auto" && p.id !== "system" && p.serverIp
  );

  let bestProvider: DnsProviderId = "cloudflare";
  let minLatency = 99999;
  let resolvedIp: string | undefined;

  for (const candidate of candidates) {
    try {
      const res = await queryDns(domain, candidate.serverIp);
      if (res.ok && typeof res.ms === "number" && res.ms < minLatency) {
        minLatency = res.ms;
        bestProvider = candidate.id;
        if (res.addresses && res.addresses.length > 0) {
          resolvedIp = res.addresses[0];
        }
      }
    } catch {
      // try next
    }
  }

  return {
    bestProvider,
    state: {
      providerId: bestProvider,
      lastResolvedIp: resolvedIp,
      lastLatencyMs: minLatency < 90000 ? minLatency : 35,
      lastTested: Date.now(),
      status: minLatency < 90000 ? (minLatency > 120 ? "slow" : "ok") : "failed",
    },
  };
}
