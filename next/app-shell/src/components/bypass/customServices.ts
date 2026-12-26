import { SERVICES } from "../../data/hostsServices";
import { GROUP_ORDER, loadExcludedTargets, saveExcludedTargets } from "./presetCatalog";

export interface CustomService {
  id: string;
  name: string;
  kind: "site" | "app";
  domains: string[];
  exePath?: string;
  processes: string[];
  createdAt: number;
}

const STORAGE_KEY = "primebypass_custom_user_services";
const nameKey = (name: string) => name.toLowerCase().replace(/[\s/]+/g, "");
const reserved = new Set([
  ...GROUP_ORDER, "Мои сайты", ...SERVICES.flatMap((s) => [s.title, s.id]),
  ...Object.getOwnPropertyNames(Object.prototype),
].map(nameKey));

export function normalizeSiteDomain(raw: string): string {
  const value = raw.trim();
  const invalid = new Error(`Проверьте адрес «${value}». Нужен домен или ссылка HTTP/HTTPS.`);
  if (!value || /[\s\\]/.test(value) || /^(?!https?:\/\/)[a-z]+:\/\//i.test(value)) throw invalid;
  let url: URL;
  try {
    url = new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`);
  } catch {
    throw invalid;
  }
  const domain = url.hostname.toLowerCase().replace(/\.$/, "");
  if (url.username || url.password || domain.length > 253 || !domain.includes(".") || /\.\d+$/.test(domain) ||
    domain.split(".").some((part) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) throw invalid;
  return domain;
}

function loadSites(): CustomService[] {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (raw === null) return [];
  const items = JSON.parse(raw);
  if (!Array.isArray(items) || items.some((item) => !item || typeof item.name !== "string" || !item.name.trim() ||
    !Array.isArray(item.domains) || item.domains.some((d: unknown) => typeof d !== "string") ||
    (item.processes != null && (!Array.isArray(item.processes) || item.processes.some((p: unknown) => typeof p !== "string"))))) {
    throw new Error("Некорректный формат списка сайтов.");
  }
  const used = new Set([...reserved, ...items.map((s) => nameKey(s.name))]);
  const seen = new Set(reserved);
  const ids = new Set<string>();
  return items.map((item, index) => {
    let name = item.name.trim();
    if (seen.has(nameKey(name))) {
      do { name += " (свой)"; } while (used.has(nameKey(name)));
      used.add(nameKey(name));
    }
    seen.add(nameKey(name));
    const id = typeof item.id === "string" && item.id ? item.id : `legacy_${index}`;
    if (ids.has(id)) throw new Error("Повторяющийся идентификатор сайта.");
    ids.add(id);
    return {
      id,
      name,
      kind: item.kind === "app" ? "app" : "site",
      domains: [...new Set<string>(item.domains.map(normalizeSiteDomain))],
      exePath: typeof item.exePath === "string" ? item.exePath : undefined,
      processes: Array.isArray(item.processes) ? item.processes : [],
      createdAt: item.createdAt || Date.now(),
    };
  });
}

export function readSiteCatalog(): { sites: CustomService[]; error?: string } {
  try {
    return { sites: loadSites() };
  } catch (error) {
    const reason = error instanceof SyntaxError ? "Повреждён JSON." : (error as Error).message;
    return { sites: [], error: `Не удалось прочитать «Мои сайты». ${reason} Исходный список сохранён без изменений.` };
  }
}

export function readCustomServices() {
  return readSiteCatalog().sites;
}

function editableSites() {
  const { sites, error } = readSiteCatalog();
  if (error) throw new Error(error);
  return sites;
}

function makeSite(existing: CustomService[], name: string, domains: string[], kind: "site" | "app", exePath?: string, processes: string[] = []): CustomService {
  if (typeof name !== "string" || !Array.isArray(domains) || !domains.length || !domains.every((d) => typeof d === "string")) {
    throw new Error("Укажите хотя бы один домен для каждого сайта.");
  }
  const unique = [...new Set(domains.map(normalizeSiteDomain))];
  if (unique.length > 64) throw new Error("В один профиль можно добавить до 64 доменов.");
  const title = name.trim() || unique[0];
  if (reserved.has(nameKey(title))) throw new Error(`«${title}» — встроенный профиль. Задайте другое название.`);
  for (const site of existing) {
    if (nameKey(site.name) === nameKey(title)) throw new Error(`Сайт «${site.name}» уже есть. Измените его или укажите другое название.`);
    const duplicate = unique.find((domain) => site.domains.includes(domain));
    if (duplicate) throw new Error(`${duplicate} уже добавлен в «${site.name}».`);
  }
  const app = kind === "app";
  const path = app && typeof exePath === "string" ? exePath.trim() || undefined : undefined;
  const names = app && Array.isArray(processes) ? processes.map((p) => p.trim().replace(/^.*[\\/]/, "")).filter(Boolean) : [];
  if (path && !names.length) names.push(path.replace(/^.*[\\/]/, ""));
  return {
    id: `custom_${crypto.randomUUID()}`, name: title, domains: unique, kind: app ? "app" : "site",
    exePath: path, processes: [...new Set(names)], createdAt: Date.now(),
  };
}

function saveSites(sites: CustomService[], added: CustomService[] = [], previous?: CustomService, replacement?: CustomService) {
  const dns = previous ? JSON.parse(localStorage.getItem("pb_target_dns_map") || "{}") : {};
  const warp: string[] = previous ? JSON.parse(localStorage.getItem("primebypass_warp_fallback") || "[]") : [];
  if (!dns || typeof dns !== "object" || !Array.isArray(warp)) throw new Error("Не удалось прочитать настройки DNS и WARP.");
  localStorage.setItem(STORAGE_KEY, JSON.stringify(sites));
  for (const site of added) localStorage.setItem(`pp.grp.${site.name}`, "1");
  if (previous) {
    const changed = previous.domains.join(",") !== replacement?.domains.join(",");
    for (const prefix of ["pp.grp.", "pp.def.", "pp.top5."]) {
      const key = prefix + previous.name;
      const value = localStorage.getItem(key);
      localStorage.removeItem(key);
      if (replacement && value !== null && !(changed && prefix === "pp.top5.")) {
        localStorage.setItem(prefix + replacement.name, value);
      }
    }
    const excluded = loadExcludedTargets();
    if (excluded.includes(previous.name)) {
      saveExcludedTargets(excluded.flatMap((t) => t !== previous.name ? [t] : replacement ? [replacement.name] : []));
    }
    if (warp.includes(previous.name)) {
      const next = warp.flatMap((t) => t !== previous.name ? [t] : replacement && !changed ? [replacement.name] : []);
      localStorage.setItem("primebypass_warp_fallback", JSON.stringify(next));
    }
    if (Object.hasOwn(dns, previous.name)) {
      const state = dns[previous.name];
      delete dns[previous.name];
      if (replacement && !changed) dns[replacement.name] = state;
      localStorage.setItem("pb_target_dns_map", JSON.stringify(dns));
    }
  }
  window.dispatchEvent(new Event("pp:sites-changed"));
}

export function addCustomService(name: string, domains: string[], kind: "site" | "app", exePath?: string, processes?: string[]) {
  const sites = editableSites();
  const site = makeSite(sites, name, domains, kind, exePath, processes);
  saveSites([...sites, site], [site]);
}

export function updateCustomService(id: string, name: string, domains: string[], kind: "site" | "app", exePath?: string, processes?: string[]) {
  const sites = editableSites();
  const previous = sites.find((s) => s.id === id);
  if (!previous) throw new Error("Сайт уже удалён.");
  const site = makeSite(sites.filter((s) => s.id !== id), name, domains, kind, exePath, processes);
  site.id = id;
  site.createdAt = previous.createdAt;
  saveSites(sites.map((s) => s.id === id ? site : s), [], previous, site);
}

export function removeCustomService(id: string) {
  const sites = editableSites();
  saveSites(sites.filter((s) => s.id !== id), [], sites.find((s) => s.id === id));
}

export function exportCustomServicesJson() {
  const { sites, error } = readSiteCatalog();
  const data = error ? localStorage.getItem(STORAGE_KEY)! : JSON.stringify({ version: 1, exportedAt: new Date().toISOString(), services: sites }, null, 2);
  const url = URL.createObjectURL(new Blob([data], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `primebypass-custom-services-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export function importCustomServicesJson(json: string): { ok: boolean; count: number; error?: string } {
  try {
    const parsed = JSON.parse(json);
    const items = Array.isArray(parsed) ? parsed : parsed?.services;
    if (!Array.isArray(items) || !items.length) throw new Error("Файл не содержит списка сайтов.");
    const sites = editableSites();
    const before = sites.length;
    for (const item of items) {
      if (!item || typeof item !== "object") throw new Error("Некорректная запись сайта.");
      sites.push(makeSite(sites, item.name ?? "", item.domains, item.kind, item.exePath, item.processes));
    }
    saveSites(sites, sites.slice(before));
    return { ok: true, count: items.length };
  } catch (error) {
    return { ok: false, count: 0, error: error instanceof SyntaxError ? "Не удалось прочитать JSON." : (error as Error).message };
  }
}
