import type { PresetInfo, WsSelection } from "../../api";
import type { CustomService } from "./customServices";

export const GROUP_ORDER = [
  "Все сайты",
  "Общий",
  "YouTube",
  "Twitch",
  "Instagram",
  "Facebook",
  "Twitter/X",
  "TikTok",
  "LinkedIn",
  "Discord",
  "Telegram",
  "WhatsApp",
  "ChatGPT",
  "Anthropic",
  "Gemini",
  "DeepSeek",
  "Steam",
  "Roblox",
  "Epic Games",
  "Riot/Valorant",
  "Ubisoft",
  "itch.io",
  "Microsoft Store",
  "SoundCloud",
  "Google",
  "Google бэкенд",
  "Cloudflare",
  "Amazon",
  "Apple",
  "GitHub",
  "Speedtest",
  "Торренты",
  "Obsidian",
  "Notion",
  "Fandom",
  "Vencord",
] as const;

const PROFILE_CATEGORIES: Array<{ title: string; targets: string[] }> = [
  { title: "Видео и стримы", targets: ["YouTube", "Twitch"] },
  { title: "Соцсети", targets: ["Instagram", "Facebook", "Twitter/X", "TikTok", "LinkedIn"] },
  { title: "Мессенджеры", targets: ["Discord", "Telegram", "WhatsApp"] },
  { title: "ИИ-сервисы", targets: ["ChatGPT", "Anthropic", "Gemini", "DeepSeek"] },
  {
    title: "Игры",
    targets: ["Steam", "Roblox", "Epic Games", "Riot/Valorant", "Ubisoft", "itch.io", "Microsoft Store"],
  },
  { title: "Медиа", targets: ["SoundCloud"] },
  {
    title: "Инфраструктура",
    targets: ["Google", "Google бэкенд", "Cloudflare", "Amazon", "Apple", "GitHub", "Speedtest"],
  },
  { title: "Разное", targets: ["Торренты", "Obsidian", "Notion", "Fandom", "Vencord"] },
];

const DEFAULT_ON = new Set<string>(["Все сайты"]);

const TARGET_DESCRIPTIONS: Record<string, string> = {
  "Все сайты": "универсальные пресеты для большинства заблокированных сайтов",
  Общий: "пресеты без привязки к конкретному сервису",
  YouTube: "видео, трансляции и превью",
  Twitch: "стримы, чат и превью",
  Instagram: "лента, сторис и CDN картинок",
  Facebook: "лента, видео и CDN",
  "Twitter/X": "лента, картинки и короткие ссылки",
  TikTok: "лента, видео и CDN",
  LinkedIn: "лента, профили и картинки",
  Discord: "чат, голос, обновления и медиа",
  Telegram: "мессенджер, веб-клиент и дата-центры",
  WhatsApp: "веб-клиент и медиа",
  ChatGPT: "чат, API и статика OpenAI",
  Anthropic: "Claude и API Anthropic",
  Gemini: "Gemini и сервисы Google AI",
  DeepSeek: "чат и API DeepSeek",
  Steam: "магазин, сообщество и загрузки",
  Roblox: "игра, сайт и CDN",
  "Epic Games": "магазин Epic и Fortnite",
  "Riot/Valorant": "League of Legends и Valorant",
  Ubisoft: "магазин и лаунчер",
  "itch.io": "магазин инди-игр",
  "Microsoft Store": "магазин и загрузки Microsoft",
  SoundCloud: "музыка и CDN",
  Google: "поиск и сайты Google",
  "Google бэкенд": "служебные домены Google для чужих сайтов",
  Cloudflare: "инфраструктура Cloudflare и CloudFront",
  Amazon: "магазин и облако AWS",
  Apple: "сервисы Apple",
  GitHub: "репозитории, файлы и статика",
  Speedtest: "замеры скорости",
  Торренты: "rutracker и rutor",
  Obsidian: "заметки и синхронизация",
  Notion: "заметки и рабочие пространства",
  Fandom: "вики и фан-порталы",
  Vencord: "модификация клиента Discord",
};

const TARGET_PROBES: Record<string, string> = {
  YouTube: "www.youtube.com",
  Twitch: "www.twitch.tv",
  Instagram: "www.instagram.com",
  Facebook: "www.facebook.com",
  "Twitter/X": "x.com",
  TikTok: "www.tiktok.com",
  LinkedIn: "www.linkedin.com",
  Discord: "discord.com",
  Telegram: "telegram.org",
  WhatsApp: "web.whatsapp.com",
  ChatGPT: "chatgpt.com",
  Anthropic: "claude.ai",
  Gemini: "gemini.google.com",
  DeepSeek: "chat.deepseek.com",
  Steam: "store.steampowered.com",
  Roblox: "www.roblox.com",
  "Epic Games": "www.epicgames.com",
  "Riot/Valorant": "www.riotgames.com",
  Ubisoft: "www.ubisoft.com",
  "itch.io": "itch.io",
  "Microsoft Store": "apps.microsoft.com",
  SoundCloud: "soundcloud.com",
  Google: "www.google.com",
  Cloudflare: "www.cloudflare.com",
  Amazon: "www.amazon.com",
  Apple: "www.apple.com",
  GitHub: "github.com",
  Speedtest: "www.speedtest.net",
  Торренты: "rutracker.org",
  Obsidian: "obsidian.md",
  Notion: "www.notion.so",
  Fandom: "www.fandom.com",
};

export const TARGET_WARP_DOMAINS: Record<string, string[]> = {
  YouTube: ["youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtu.be", "youtube-nocookie.com"],
  Discord: ["discord.com", "discordapp.com", "discord.gg", "discord.media", "discordapp.net", "discordcdn.com"],
  Telegram: ["telegram.org", "t.me", "web.telegram.org", "tdesktop.com", "tg.dev", "telesco.pe"],
  WhatsApp: ["whatsapp.com", "web.whatsapp.com", "whatsapp.net", "wa.me"],
  Instagram: ["instagram.com", "cdninstagram.com"],
  Facebook: ["facebook.com", "fbcdn.net", "fb.com"],
  "Twitter/X": ["x.com", "twitter.com", "twimg.com", "t.co"],
  LinkedIn: ["linkedin.com", "licdn.com"],
  ChatGPT: ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"],
  Gemini: [
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "aistudio.google.com",
    "geller-pa.googleapis.com",
    "alkalimakersuite-pa.clients6.google.com",
  ],
  Anthropic: ["claude.ai", "anthropic.com"],
  Perplexity: ["perplexity.ai"],
  DeepSeek: ["deepseek.com"],
  Notion: ["notion.so", "notion.site", "notion-static.com"],
  Spotify: ["spotify.com", "scdn.co", "spotifycdn.com"],
  Netflix: ["netflix.com", "nflxvideo.net", "nflximg.net"],
  SoundCloud: ["soundcloud.com", "sndcdn.com"],
  TikTok: ["tiktok.com", "tiktokv.com", "tiktokcdn.com"],
  Twitch: ["twitch.tv", "jtvnw.net", "ttvnw.net"],
  GitHub: ["github.com", "githubusercontent.com", "githubassets.com"],
  "Торренты": ["rutracker.org", "rutor.info", "rutor.is", "nnmclub.to"],
  Patreon: ["patreon.com", "patreonusercontent.com"],
  Roblox: ["roblox.com", "rbxcdn.com"],
  Steam: ["steampowered.com", "steamcommunity.com", "steamstatic.com"],
  "Epic Games": ["epicgames.com", "unrealengine.com"],
  "Riot/Valorant": [
    "riotgames.com",
    "www.riotgames.com",
    "riotcdn.net",
    "valorant.com",
    "playvalorant.com",
    "leagueoflegends.com",
  ],
  Ubisoft: ["ubisoft.com", "ubi.com"],
  "itch.io": ["itch.io", "itch.zone"],
  "Microsoft Store": ["microsoft.com", "apps.microsoft.com", "live.com"],
  Google: ["google.com", "www.google.com"],
  "Google бэкенд": ["googleapis.com", "gstatic.com", "googleusercontent.com"],
  Cloudflare: ["cloudflare.com", "cdnjs.cloudflare.com"],
  Amazon: ["amazon.com", "media-amazon.com"],
  Apple: ["apple.com", "icloud.com"],
  Speedtest: ["speedtest.net", "ooklaserver.net"],
  Obsidian: ["obsidian.md"],
  Fandom: ["fandom.com"],
  Vencord: ["vencord.dev"],
};

function cleanWarpDomain(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/^\*\./, "");
}

export function getWarpProcessesForTargets(targets: string[], sites: CustomService[]) {
  const processes = targets.flatMap(target => {
    if (target === "Telegram") return ["Telegram.exe"];
    if (target === "Discord") return ["Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"];
    if (target === "WhatsApp") return ["WhatsApp.exe"];
    return sites.find(site => site.name === target)?.processes ?? [];
  });
  return [...new Set(processes.filter(name => /\.exe$/i.test(name)))];
}

export function getWarpDomainsForTargets(
  targets: string[],
  customServices: CustomService[] = [],
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];

  const pushDomain = (raw: string) => {
    const clean = cleanWarpDomain(raw);
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  };

  for (const target of targets) {
    const tLower = target.trim().toLowerCase();
    let matched = false;

    const directList =
      TARGET_WARP_DOMAINS[target] ||
      Object.entries(TARGET_WARP_DOMAINS).find(([k]) => k.toLowerCase() === tLower)?.[1];
    if (directList && directList.length > 0) {
      matched = true;
      for (const d of directList) pushDomain(d);
    }

    const customMatch = customServices.find((svc) => svc.name.trim().toLowerCase() === tLower);
    if (customMatch) {
      const probe = (customMatch as CustomService & { probe?: string }).probe;
      if (customMatch.domains && customMatch.domains.length > 0) {
        matched = true;
        for (const d of customMatch.domains) pushDomain(d);
      }
      if (probe) {
        matched = true;
        pushDomain(probe);
      }
    }

    if (!matched) {
      const probe =
        TARGET_PROBES[target] ||
        Object.entries(TARGET_PROBES).find(([k]) => k.toLowerCase() === tLower)?.[1];
      if (probe) {
        pushDomain(probe.replace(/^www\./i, ""));
      }
    }
  }

  return out;
}

const EXTRA_DOMAIN_TARGETS: Record<string, string> = {
  "googlevideo.com": "YouTube",
  "youtu.be": "YouTube",
  "instagram.com": "Instagram",
  "gateway.discord.gg": "Discord",
  "open.spotify.com": "SoundCloud",
  "www.netflix.com": "Все сайты",
  "www.reddit.com": "Все сайты",
  "www.perplexity.ai": "ChatGPT",
  "signal.org": "Telegram",
};

const PROFILE_MODE_KEY = "pp.mode";
const EXCLUDE_GAMES_KEY = "pp.exclude_games";

export const GAME_TARGETS = new Set<string>([
  "Steam",
  "Roblox",
  "Epic Games",
  "Riot/Valorant",
  "Ubisoft",
  "itch.io",
  "Microsoft Store",
  "EA / Origin",
  "Battle.net",
  "GOG",
  "Dead by Daylight",
  "Tanki Online",
]);

export function isGameTarget(target: string): boolean {
  if (!target) return false;
  if (GAME_TARGETS.has(target)) return true;
  const normalized = target.trim().toLowerCase();
  for (const game of GAME_TARGETS) {
    if (game.toLowerCase() === normalized) return true;
  }
  return (
    normalized.includes("steam") ||
    normalized.includes("epic") ||
    normalized.includes("fortnite") ||
    normalized.includes("microsoft store") ||
    normalized.includes("microsoft-store") ||
    normalized.includes("ms store") ||
    normalized.includes("xbox") ||
    normalized.includes("roblox") ||
    normalized.includes("riot") ||
    normalized.includes("valorant") ||
    normalized.includes("ubisoft") ||
    normalized.includes("uplay") ||
    normalized.includes("itch.io") ||
    normalized.includes("tanki") ||
    normalized.includes("blizzard") ||
    normalized.includes("battlenet") ||
    normalized.includes("battle.net") ||
    normalized.includes("gog") ||
    normalized.includes("dead by daylight") ||
    normalized.includes("игры") ||
    normalized.includes("game")
  );
}

export function readExcludeGames(): boolean {
  try {
    return localStorage.getItem(EXCLUDE_GAMES_KEY) === "1";
  } catch {
    return false;
  }
}

export function saveExcludeGames(value: boolean): void {
  try {
    localStorage.setItem(EXCLUDE_GAMES_KEY, value ? "1" : "0");
  } catch {
    return;
  }
}

export interface ExcludedApp {
  name: string;
  title?: string;
  is_game?: boolean;
}

const EXCLUDED_TARGETS_KEY = "pp.excluded_targets";
const EXCLUDED_APPS_KEY = "pp.excluded_apps";

export function loadExcludedTargets(): string[] {
  try {
    const raw = localStorage.getItem(EXCLUDED_TARGETS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === "string")
      : [];
  } catch {
    return [];
  }
}

export function saveExcludedTargets(targets: string[]): void {
  try {
    localStorage.setItem(EXCLUDED_TARGETS_KEY, JSON.stringify(targets));
  } catch {
    return;
  }
}

export function loadExcludedApps(): ExcludedApp[] {
  try {
    const raw = localStorage.getItem(EXCLUDED_APPS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is ExcludedApp =>
        Boolean(item && typeof item === "object" && typeof (item as ExcludedApp).name === "string"),
    );
  } catch {
    return [];
  }
}

export function saveExcludedApps(apps: ExcludedApp[]): void {
  try {
    localStorage.setItem(EXCLUDED_APPS_KEY, JSON.stringify(apps));
  } catch {
    return;
  }
}

export function mapExeToCatalogTarget(exeName: string, sites: CustomService[] = []): string | null {
  const lower = exeName.trim().toLowerCase();
  if (!lower) return null;
  const site = sites.find(s => s.processes.some(p => p.toLowerCase() === lower));
  if (site) return site.name;
  if (lower === "steam.exe" || lower.startsWith("steam")) return "Steam";
  if (lower.startsWith("roblox")) return "Roblox";
  if (lower.startsWith("epicgames") || lower === "epicwebhelper.exe" || lower.startsWith("fortniteclient")) return "Epic Games";
  if (lower === "battle.net.exe") return "Battle.net";
  if (lower === "eadesktop.exe" || lower === "origin.exe") return "EA / Origin";
  if (lower === "galaxyclient.exe") return "GOG";
  if (lower.startsWith("riotclient") || lower.startsWith("valorant")) return "Riot/Valorant";
  if (lower === "upc.exe" || lower.startsWith("ubisoft")) return "Ubisoft";
  if (lower.startsWith("discord")) return "Discord";
  if (lower.startsWith("telegram")) return "Telegram";
  return null;
}

const gameDomains: Record<string, string[]> = {
  Steam: [...TARGET_WARP_DOMAINS.Steam, "steamcontent.com", "steamserver.net", "steamusercontent.com", "steam-chat.com", "steamgames.com", "steamcdn-a.akamaihd.net"],
  "Epic Games": [...TARGET_WARP_DOMAINS["Epic Games"], "epicgames.dev", "epicgamescdn.com", "fortnite.com", "epicgames-download1.akamaized.net"],
  "Microsoft Store": ["apps.microsoft.com", "storeedgefd.dsx.mp.microsoft.com", "xbox.com", "xboxlive.com", "xboxservices.com"],
  "EA / Origin": ["ea.com", "origin.com"],
  "Battle.net": ["battle.net", "blizzard.com", "blzstatic.com"],
  GOG: ["gog.com", "gog-statics.com"],
  "Dead by Daylight": ["deadbydaylight.com", "bhvr.com"],
  "Tanki Online": ["tankionline.com"],
};

export function systemExclusions(targets: Set<string>, games: boolean, sites: CustomService[]) {
  const selected = new Set(targets);
  if (games) {
    for (const target of GAME_TARGETS) selected.add(target);
    for (const site of sites) if (isGameTarget(site.name)) selected.add(site.name);
  }
  const domains = [...selected].flatMap(target => sites.find(s => s.name === target)?.domains ??
    (Object.hasOwn(gameDomains, target) ? gameDomains[target] : Object.hasOwn(TARGET_WARP_DOMAINS, target) ? TARGET_WARP_DOMAINS[target] : []));
  return [...new Set(domains)];
}

export type ProfileMode = "auto" | "profiles" | "system";

export function selectStrategies(profiles: Record<string, string>, services: CustomService[]): WsSelection {
  const names = new Set<string>();
  const custom_sites: NonNullable<WsSelection["custom_sites"]> = [];
  for (const [target, name] of Object.entries(profiles)) {
    const custom = services.find((s) => s.name === target);
    if (!name) throw new Error(`Для «${target}» нет подходящей стратегии.`);
    if (custom) {
      if (!custom.domains.length) throw new Error(`Добавьте домены для «${target}» в разделе «Мои сайты».`);
      custom_sites.push({ name, domains: custom.domains });
    } else {
      names.add(name);
    }
  }
  return { names: [...names], custom_sites };
}

export interface PresetGroup {
  target: string;
  custom?: boolean;
  presets: PresetInfo[];
}

export interface ProfileCategory {
  title: string;
  groups: PresetGroup[];
}

export function targetDescription(target: string): string {
  return TARGET_DESCRIPTIONS[target] ?? "";
}

export function targetProbe(target: string): string {
  return TARGET_PROBES[target] ?? "";
}

export function targetForDomain(domain: string): string | null {
  const direct = Object.entries(TARGET_PROBES).find(([, probe]) => probe === domain);
  if (direct) return direct[0];
  return EXTRA_DOMAIN_TARGETS[domain] ?? null;
}

function sortPresets(list: PresetInfo[]): PresetInfo[] {
  return [...list].sort((a, b) => a.name.localeCompare(b.name, "ru", { sensitivity: "base" }));
}

export function buildGroups(presets: PresetInfo[]): PresetGroup[] {
  const map = new Map<string, PresetInfo[]>();
  for (const preset of presets) {
    const targets = preset.targets && preset.targets.length > 0 ? preset.targets : ["Общий"];
    for (const target of targets) {
      if (target === "Мои сайты") continue;
      const bucket = map.get(target);
      if (bucket) bucket.push(preset);
      else map.set(target, [preset]);
    }
  }
  const ordered: PresetGroup[] = [];
  const seen = new Set<string>();
  for (const target of GROUP_ORDER) {
    const bucket = map.get(target);
    if (bucket) {
      ordered.push({ target, presets: sortPresets(bucket) });
      seen.add(target);
    }
  }
  const rest = [...map.keys()].filter((target) => !seen.has(target)).sort((a, b) => a.localeCompare(b, "ru"));
  for (const target of rest) ordered.push({ target, presets: sortPresets(map.get(target)!) });
  return ordered;
}

export function isEnabled(target: string, saved: Record<string, boolean>): boolean {
  return Object.hasOwn(saved, target) ? saved[target] : DEFAULT_ON.has(target);
}

export function isUniversal(target: string): boolean {
  return target === "Все сайты" || target === "Общий";
}

export function saveEnabled(target: string, value: boolean): void {
  try {
    localStorage.setItem(`pp.grp.${target}`, value ? "1" : "0");
  } catch {
    return;
  }
}

export function loadEnabled(): Record<string, boolean> {
  const map: Record<string, boolean> = {};
  try {
    for (let index = 0; index < localStorage.length; index += 1) {
      const key = localStorage.key(index);
      if (!key || !key.startsWith("pp.grp.")) continue;
      map[key.slice("pp.grp.".length)] = localStorage.getItem(key) === "1";
    }
  } catch {
    return map;
  }
  return map;
}

export function saveDefault(target: string, name: string): void {
  try {
    localStorage.setItem(`pp.def.${target}`, name);
  } catch {
    return;
  }
}

export function loadDefaults(): Record<string, string> {
  const map: Record<string, string> = {};
  try {
    for (let index = 0; index < localStorage.length; index += 1) {
      const key = localStorage.key(index);
      if (!key || !key.startsWith("pp.def.")) continue;
      const value = localStorage.getItem(key);
      if (value) map[key.slice("pp.def.".length)] = value;
    }
  } catch {
    return map;
  }
  return map;
}

export function readProfileMode(): ProfileMode {
  try {
    const val = localStorage.getItem(PROFILE_MODE_KEY);
    return val === "profiles" || val === "system" ? val : "auto";
  } catch {
    return "auto";
  }
}

export function saveProfileMode(mode: ProfileMode): void {
  try {
    localStorage.setItem(PROFILE_MODE_KEY, mode);
  } catch {
    return;
  }
}

export function enableOnlyTargets(targets: string[], allTargets: string[]): void {
  const wanted = new Set(targets);
  for (const target of allTargets) saveEnabled(target, wanted.has(target));
  saveProfileMode("profiles");
}

export function presetsLabel(count: number): string {
  const mod10 = count % 10;
  const mod100 = count % 100;
  if (mod10 === 1 && mod100 !== 11) return `${count} пресет`;
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return `${count} пресета`;
  return `${count} пресетов`;
}

export function visiblePresets(group: PresetGroup, search: string): PresetInfo[] {
  const query = search.trim().toLowerCase();
  if (query === "") return group.presets;
  const byTarget =
    group.target.toLowerCase().includes(query) || targetDescription(group.target).toLowerCase().includes(query);
  if (byTarget) return group.presets;
  return group.presets.filter(
    (preset) => preset.name.toLowerCase().includes(query) || preset.description.toLowerCase().includes(query),
  );
}

export function groupMatches(group: PresetGroup, search: string): boolean {
  return visiblePresets(group, search).length > 0;
}

export function categorizeProfiles(groups: PresetGroup[]): ProfileCategory[] {
  const result: ProfileCategory[] = [];
  const used = new Set<string>();
  for (const category of PROFILE_CATEGORIES) {
    const items = groups.filter((group) => category.targets.includes(group.target));
    if (items.length === 0) continue;
    for (const item of items) used.add(item.target);
    result.push({ title: category.title, groups: items });
  }
  const rest = groups.filter((group) => !used.has(group.target));
  if (rest.length > 0) result.push({ title: "Другие профили", groups: rest });
  return result;
}
