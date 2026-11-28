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

export function exportCustomServicesJson(): void {
  const services = readCustomServices();
  const data = {
    version: 1,
    exportedAt: new Date().toISOString(),
    services,
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `primebypass-custom-services-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function importCustomServicesJson(jsonString: string): { ok: boolean; count: number; error?: string } {
  try {
    const parsed = JSON.parse(jsonString);
    const items = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.services) ? parsed.services : null;
    if (!items || items.length === 0) {
      return { ok: false, count: 0, error: "Файл не содержит списка сервисов." };
    }
    let added = 0;
    for (const item of items) {
      if (item && typeof item === "object" && typeof item.name === "string" && item.name.trim()) {
        const domains = Array.isArray(item.domains) ? item.domains : [];
        const kind = item.kind === "app" ? "app" : "site";
        const processes = Array.isArray(item.processes) ? item.processes : [];
        addCustomService(item.name, domains, kind, item.exePath, processes);
        added++;
      }
    }
    return { ok: true, count: added };
  } catch (e) {
    return { ok: false, count: 0, error: "Некорректный JSON: " + String(e instanceof Error ? e.message : e) };
  }
}

