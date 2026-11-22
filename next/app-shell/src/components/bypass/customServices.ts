export interface CustomService {
  id: string;
  name: string;
  kind: "site" | "app";
  domains: string[];
  exePath?: string;
  processes: string[];
  enabled: boolean;
  createdAt: number;
}

const STORAGE_KEY = "primebypass_custom_user_services";

export function readCustomServices(): CustomService[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.map((item) => ({
      id: item.id || `custom_${Date.now()}`,
      name: item.name || "Пользовательский сервис",
      kind: item.kind === "app" ? "app" : "site",
      domains: Array.isArray(item.domains) ? item.domains : [],
      exePath: item.exePath || undefined,
      processes: Array.isArray(item.processes) ? item.processes : [],
      enabled: item.enabled !== false,
      createdAt: item.createdAt || Date.now(),
    }));
  } catch {
    return [];
  }
}

export function saveCustomServices(services: CustomService[]): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(services));
  } catch (_) {}
}

export function addCustomService(
  name: string,
  domains: string[],
  kind: "site" | "app" = "site",
  exePath?: string,
  processes: string[] = [],
): CustomService {
  const cleanDomains = domains
    .map((d) => d.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""))
    .filter(Boolean);

  const cleanProcesses = processes
    .map((p) => p.trim().replace(/^.*[\\/]/, ""))
    .filter(Boolean);

  if (exePath && cleanProcesses.length === 0) {
    const base = exePath.replace(/^.*[\\/]/, "");
    if (base) cleanProcesses.push(base);
  }

  const newService: CustomService = {
    id: `custom_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    name: name.trim(),
    kind,
    domains: Array.from(new Set(cleanDomains)),
    exePath,
    processes: Array.from(new Set(cleanProcesses)),
    enabled: true,
    createdAt: Date.now(),
  };

  const current = readCustomServices();
  const next = [...current.filter((s) => s.name.toLowerCase() !== newService.name.toLowerCase()), newService];
  saveCustomServices(next);
  return newService;
}

export function updateCustomService(
  id: string,
  name: string,
  domains: string[],
  kind: "site" | "app" = "site",
  exePath?: string,
  processes: string[] = [],
): void {
  const cleanDomains = domains
    .map((d) => d.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""))
    .filter(Boolean);

  const cleanProcesses = processes
    .map((p) => p.trim().replace(/^.*[\\/]/, ""))
    .filter(Boolean);

  if (exePath && cleanProcesses.length === 0) {
    const base = exePath.replace(/^.*[\\/]/, "");
    if (base) cleanProcesses.push(base);
  }

  const current = readCustomServices();
  const next = current.map((s) =>
    s.id === id
      ? {
          ...s,
          name: name.trim(),
          kind,
          domains: Array.from(new Set(cleanDomains)),
          exePath: exePath || s.exePath,
          processes: Array.from(new Set(cleanProcesses)),
        }
      : s,
  );
  saveCustomServices(next);
}

export function removeCustomService(id: string): void {
  const current = readCustomServices();
  const next = current.filter((s) => s.id !== id);
  saveCustomServices(next);
}
