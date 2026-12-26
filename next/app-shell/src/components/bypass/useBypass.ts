import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  updateHosts,
  fetchCheckSites,
  fetchCheckStatus,
  fetchPresets,
  fetchPrivilege,
  fetchWarpTunnelStatus,
  fetchWsLogs,
  fetchWsStatus,
  grantPrivilege,
  HostlistMode,
  PresetInfo,
  PrivilegeInfo,
  SiteCheckResult,
  startWarpTunnel,
  startWs,
  stopWarpTunnel,
  stopWs,
  WsStartError,
  WsStatus,
} from "../../api";
import { SERVICES } from "../../data/hostsServices";
import {
  buildGroups,
  ExcludedApp,
  GAME_TARGETS,
  getWarpDomainsForTargets,
  groupMatches,
  isEnabled,
  isGameTarget,
  isUniversal,
  loadDefaults,
  loadEnabled,
  loadExcludedApps,
  loadExcludedTargets,
  mapExeToCatalogTarget,
  PresetGroup,
  ProfileMode,
  readExcludeGames,
  readProfileMode,
  saveEnabled,
  saveExcludedApps,
  saveExcludedTargets,
  saveExcludeGames,
  saveProfileMode,
  targetProbe,
} from "./presetCatalog";
import {
  getBestProfileForTarget,
  getOrderedPresetCandidates,
  getTop5Profiles,
  isBroadGamePreset,
  ProfileScore,
  recordMeasuredProfileLatency,
  reportProfileFailure,
  setActiveProfileInTop5,
} from "./profileRanking";
import { CustomService, readCustomServices } from "./customServices";
import {
  benchmarkAllDnsForDomains,
  DnsProviderId,
  loadTargetDnsMap,
  resolveTargetDns,
  resolveHostsRows,
  saveTargetDns,
  TargetDnsState,
} from "./targetDns";
import { AppSettings, elevationBridge, requestAdmin, settingsBridge } from "../../electronBridge";

const AUTO_PICK_POLLS = 160;
const MAX_AUTO_CONFIG_ROUNDS = 10;
const AUTO_WARP_FALLBACK_KEY = "pp.auto_warp_fallback";
const LOG_KEEP = 500;
const STATUS_POLL_MS = 2000;
const LOG_POLL_MS = 1500;

function readAutoWarpFallback(): boolean {
  try {
    const val = localStorage.getItem(AUTO_WARP_FALLBACK_KEY);
    if (val === null) return true;
    return val !== "0" && val !== "false";
  } catch {
    return true;
  }
}

function saveAutoWarpFallback(value: boolean): void {
  try {
    localStorage.setItem(AUTO_WARP_FALLBACK_KEY, value ? "1" : "0");
  } catch {
    return;
  }
}

function normalizeServiceKey(name: string): string {
  return name.toLowerCase().replace(/[\s/]+/g, "");
}

function findServiceMatch(target: string) {
  const key = normalizeServiceKey(target);
  return SERVICES.find(
    (s) =>
      normalizeServiceKey(s.title) === key ||
      normalizeServiceKey(s.id) === key,
  );
}

async function probeSites(domains: string[], timeoutMs: number, attempts: number, progress?: (done: number) => void) {
  const job = await fetchCheckSites(domains, { timeoutMs, attempts });
  for (let poll = 0; poll < AUTO_PICK_POLLS; poll++) {
    await new Promise((resolve) => setTimeout(resolve, 300));
    const check = await fetchCheckStatus();
    if (check.started_at !== job.started_at) throw new Error("Уже начата другая проверка сайтов.");
    progress?.(check.results.length);
    if (!check.done) continue;
    const results = new Map(check.results.map((item) => [item.domain.toLowerCase(), item]));
    return domains.map((domain) => {
      const item = results.get(domain.toLowerCase());
      if (!item || (item.status !== "blocked" && !Number.isFinite(item.ms))) {
        throw new Error(`Нет результата проверки для ${domain}.`);
      }
      return { ...item, domain };
    });
  }
  throw new Error(`Проверка не завершилась за ${AUTO_PICK_POLLS * 0.3} с.`);
}

export function useBypass(startRequested: boolean, onConsumed: () => void, visible: boolean) {
  const [presets, setPresets] = useState<PresetInfo[]>([]);
  const [search, setSearch] = useState("");
  const [profileMode, setProfileMode] = useState<ProfileMode>(readProfileMode);
  const [autoRunning, setAutoRunning] = useState(false);
  const [autoProgress, setAutoProgress] = useState({ done: 0, total: 0 });
  const [autoNote, setAutoNote] = useState("");
  const [qnum, setQnum] = useState("300");
  const [mode, setMode] = useState<HostlistMode>("none");
  const [starting, setStarting] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [error, setError] = useState("");
  const [pollError, setPollError] = useState("");
  const [logLines, setLogLines] = useState<string[]>([]);
  const [dropped, setDropped] = useState<number | null>(null);
  const [status, setStatus] = useState<WsStatus | null>(null);
  const [privilege, setPrivilege] = useState<PrivilegeInfo | null>(null);
  const [granting, setGranting] = useState(false);
  const [awaitingGrant, setAwaitingGrant] = useState(false);
  const [elevating, setElevating] = useState(false);
  const [elevatedStart, setElevatedStart] = useState(false);
  const autostart = elevatedStart || startRequested;
  const [enabledMap, setEnabledMap] = useState<Record<string, boolean>>(loadEnabled);
  const [defaultMap] = useState<Record<string, string>>(loadDefaults);
  const [rankingVersion, setRankingVersion] = useState(0);
  const [dnsMap, setDnsMap] = useState<Record<string, TargetDnsState>>(loadTargetDnsMap);
  const [testingDnsTarget, setTestingDnsTarget] = useState<string | null>(null);
  const [benchmarkingTarget, setBenchmarkingTarget] = useState<string | null>(null);
  const [excludeGames, setExcludeGames] = useState<boolean>(readExcludeGames);
  const [autoWarpFallback, setAutoWarpFallback] = useState<boolean>(readAutoWarpFallback);
  const [excludedTargets, setExcludedTargets] = useState<string[]>(loadExcludedTargets);
  const [excludedApps, setExcludedApps] = useState<ExcludedApp[]>(loadExcludedApps);
  const logTotalRef = useRef(0);
  const autoRunningRef = useRef(false);
  const pendingAutoStartRef = useRef(false);
  const pendingForceFullRef = useRef(false);
  const autoTriggeredRef = useRef(false);

  const [customServices, setCustomServices] = useState<CustomService[]>(readCustomServices);
  const reloadCustomServices = useCallback(() => {
    setCustomServices(readCustomServices());
  }, []);

  useEffect(() => {
    if (visible) reloadCustomServices();
  }, [visible, reloadCustomServices]);

  const groups = useMemo(() => buildGroups(presets), [presets]);
  const universalGroups = groups.filter((g) => isUniversal(g.target));
  const effectiveExcludedTargetSet = useMemo(() => {
    const set = new Set<string>(excludedTargets);
    for (const app of excludedApps) {
      const mapped = mapExeToCatalogTarget(app.name);
      if (mapped) set.add(mapped);
    }
    return set;
  }, [excludedTargets, excludedApps]);

  const avoidGamePorts = useMemo(
    () => excludeGames || excludedApps.some((app) => Boolean(app.is_game)),
    [excludeGames, excludedApps],
  );

  const safeCatalogPresets = useMemo(
    () =>
      presets.filter(
        (p) =>
          !isBroadGamePreset(p.name) &&
          !(p.targets && p.targets.length > 0 && p.targets.every((t) => isGameTarget(t))),
      ),
    [presets],
  );
  const specificGroups = useMemo(() => {
    const builtin = groups.filter((g) => !isUniversal(g.target));
    const fallbackPresets =
      avoidGamePorts && safeCatalogPresets.length > 0
        ? safeCatalogPresets
        : builtin[0]?.presets || [];
    const normalizedBuiltin = builtin.map((g) => {
      if (
        avoidGamePorts &&
        !isGameTarget(g.target) &&
        safeCatalogPresets.length > 0 &&
        !g.presets.some((p) => !isBroadGamePreset(p.name))
      ) {
        return { ...g, presets: safeCatalogPresets };
      }
      return g;
    });
    const customs: PresetGroup[] = customServices.map((c) => ({
      target: c.name,
      presets: fallbackPresets.slice(0, 10),
    }));
    return [...normalizedBuiltin, ...customs];
  }, [groups, customServices, avoidGamePorts, safeCatalogPresets]);
  const hasUniversal = universalGroups.length > 0;
  const universalKnown = presets.length > 0;
  const effectiveMode: ProfileMode = profileMode;

  const [checkIntervalMinutes, setCheckIntervalMinutes] = useState(60);
  const [nextCheckSeconds, setNextCheckSeconds] = useState(60 * 60);
  const [lastCheckTime, setLastCheckTime] = useState<number | null>(null);
  const [lastFullTuneTime, setLastFullTuneTime] = useState<number | null>(null);
  const autoBlockedCount = useMemo(
    () => specificGroups.filter((g) => isEnabled(g.target, enabledMap)).length,
    [specificGroups, enabledMap],
  );
  const autoDirectCount = useMemo(
    () => Math.max(0, specificGroups.length - autoBlockedCount),
    [specificGroups.length, autoBlockedCount],
  );
  const [changingWarp, setChangingWarp] = useState(false);
  const [warpFallbackTargets, setWarpFallbackTargets] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem("primebypass_warp_fallback");
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });

  const rememberWarpTargets = useCallback((targets: string[]) => {
    setWarpFallbackTargets(targets);
    if (targets.length) localStorage.setItem("primebypass_warp_fallback", JSON.stringify(targets));
    else localStorage.removeItem("primebypass_warp_fallback");
  }, []);

  useEffect(() => {
    if (!warpFallbackTargets.length || changingWarp || autoRunning) return;
    let active = true;
    const verify = async () => {
      try {
        const tunnel = await fetchWarpTunnelStatus();
        if (!active || !tunnel.ok) return;
        const domains = new Set(tunnel.domains);
        const targets = warpFallbackTargets.filter((target) => {
          const required = getWarpDomainsForTargets([target], customServices);
          return tunnel.running && tunnel.mode === "split" && required.length && required.every((domain) => domains.has(domain));
        });
        if (targets.length !== warpFallbackTargets.length) rememberWarpTargets(targets);
      } catch (error) {
        if (active) setError(`Не удалось проверить маршруты WARP: ${(error as Error).message}`);
      }
    };
    void verify();
    const timer = window.setInterval(verify, 5000);
    return () => { active = false; window.clearInterval(timer); };
  }, [autoRunning, changingWarp, warpFallbackTargets, customServices, rememberWarpTargets]);

  const applyWarpTargets = useCallback(async (targets: string[]) => {
    if (!targets.length) {
      await stopWarpTunnel();
    } else {
      const domains = getWarpDomainsForTargets(targets, customServices);
      if (!domains.length) throw new Error("Для WARP не заданы домены.");
      await startWarpTunnel({
        mode: "split",
        domains,
        excluded_processes: excludedApps.map((app) => app.name).filter(Boolean),
        proxy_port: 40000,
      });
    }
    rememberWarpTargets(targets);
  }, [customServices, excludedApps, rememberWarpTargets]);

  const toggleAutoWarpFallback = useCallback(() => {
    setAutoWarpFallback((prev) => {
      const next = !prev;
      saveAutoWarpFallback(next);
      return next;
    });
    setLastFullTuneTime(null);
  }, []);

  const chooseProfileMode = useCallback(
    (next: ProfileMode) => {
      setProfileMode(next);
      saveProfileMode(next);
      setLastFullTuneTime(null);
      if (next === "auto" && next !== profileMode && !status?.running && !autoRunning) {
        autoTriggeredRef.current = false;
        setLastCheckTime(null);
      }
    },
    [profileMode, status?.running, autoRunning],
  );

  const syncHostsForTarget = useCallback(
    async (target: string, enable: boolean, resolved?: TargetDnsState): Promise<boolean> => {
      const match = findServiceMatch(target);
      if (!match) return true;
      if (!status || (status.platform === "windows" && !status.root)) {
        setError(!status ? "Не удалось обновить hosts: ядро недоступно." : status.privilege_error || "Выбор сохранён, но для обновления hosts нужны права администратора.");
        return false;
      }
      try {
        await updateHosts(async () => {
          const saved = resolved ?? loadTargetDnsMap()[target];
          const dns = saved?.providerId === "warp" && !warpFallbackTargets.includes(target) ? undefined : saved;
          if (!enable || dns?.providerId === "system" || dns?.providerId === "warp") {
            return new Map(match.domains.map((name) => [name, null]));
          }
          const state = !dns || (!resolved && dns.status === "failed")
            ? await resolveTargetDns(target, dns?.providerId ?? "auto", match.domains)
            : dns;
          if (state.status === "failed") throw new Error("DNS не вернул доступных адресов. Изменения не записаны.");
          const rows = await resolveHostsRows(match.domains, state);
          const missing = match.domains.filter((domain) => !rows.has(domain));
          if (missing.length) throw new Error(`Не удалось получить IP для ${missing.slice(0, 3).join(", ")}. Изменения не записаны.`);
          return rows;
        });
        return true;
      } catch (e) {
        setError(`Hosts (${target}): ${(e as Error).message}`);
        return false;
      }
    },
    [status?.platform, status?.root, status?.privilege_error, warpFallbackTargets],
  );

  const disableGameTargetsInMap = useCallback((sync: boolean) => {
    const saved = loadEnabled();
    const games = new Set([...Object.keys(saved).filter(isGameTarget), ...GAME_TARGETS]);
    const changes: Record<string, boolean> = {};
    for (const game of games) {
      if (!isEnabled(game, saved)) continue;
      changes[game] = false;
      saveEnabled(game, false);
      if (sync) void syncHostsForTarget(game, false);
    }
    if (Object.keys(changes).length) setEnabledMap((prev) => ({ ...prev, ...changes }));
  }, [syncHostsForTarget]);

  const disableExcludedTargetInMap = useCallback(
    (target: string) => {
      setEnabledMap((prevMap) => {
        if (!isEnabled(target, prevMap)) return prevMap;
        saveEnabled(target, false);
        void syncHostsForTarget(target, false);
        return { ...prevMap, [target]: false };
      });
    },
    [syncHostsForTarget],
  );

  const toggleExcludedTarget = useCallback(
    (target: string) => {
      setExcludedTargets((prev) => {
        const exists = prev.includes(target);
        const next = exists ? prev.filter((item) => item !== target) : [...prev, target];
        saveExcludedTargets(next);
        if (!exists) {
          disableExcludedTargetInMap(target);
        }
        return next;
      });
      setLastFullTuneTime(null);
    },
    [disableExcludedTargetInMap],
  );

  const toggleExcludedApp = useCallback(
    (app: ExcludedApp) => {
      const normalized = app.name.trim().toLowerCase();
      if (!normalized) return;
      setExcludedApps((prev) => {
        const exists = prev.some((item) => item.name.toLowerCase() === normalized);
        const next = exists
          ? prev.filter((item) => item.name.toLowerCase() !== normalized)
          : [...prev, { name: app.name.trim(), title: app.title, is_game: app.is_game }];
        saveExcludedApps(next);
        if (!exists) {
          const mapped = mapExeToCatalogTarget(app.name);
          if (mapped) {
            disableExcludedTargetInMap(mapped);
          }
        }
        setRankingVersion((v) => v + 1);
        return next;
      });
      setLastFullTuneTime(null);
    },
    [disableExcludedTargetInMap],
  );

  const clearExclusions = useCallback(() => {
    setExcludedTargets([]);
    saveExcludedTargets([]);
    setExcludedApps([]);
    saveExcludedApps([]);
    setRankingVersion((v) => v + 1);
    setLastFullTuneTime(null);
  }, []);

  useEffect(() => {
    let active = true;
    settingsBridge()
      .get()
      .then((s) => {
        if (!active) return;
        const mins = s.checkIntervalMinutes || 60;
        setCheckIntervalMinutes(mins);
        setNextCheckSeconds(mins * 60);
        const exGames = Boolean(s.excludeGames);
        setExcludeGames(exGames);
        saveExcludeGames(exGames);
        if (exGames) {
          disableGameTargetsInMap(false);
          setRankingVersion((v) => v + 1);
        }
      })
      .catch((error) => { if (active) setError(`Не удалось загрузить параметры обхода: ${error.message}`); });

    const onSettingsChanged = (event: Event) => {
      const detail = (event as CustomEvent<AppSettings>).detail;
      if (!detail) return;
      if (typeof detail.checkIntervalMinutes === "number") {
        const mins = detail.checkIntervalMinutes || 60;
        setCheckIntervalMinutes(mins);
        setNextCheckSeconds(mins * 60);
      }
      if (detail.excludeGames !== undefined) {
        const exGames = Boolean(detail.excludeGames);
        setExcludeGames(exGames);
        saveExcludeGames(exGames);
        if (exGames) {
          disableGameTargetsInMap(true);
        }
        setRankingVersion((v) => v + 1);
        setLastFullTuneTime(null);
      }
    };

    window.addEventListener("pp:settings-changed", onSettingsChanged);
    return () => { active = false; window.removeEventListener("pp:settings-changed", onSettingsChanged); };
  }, [disableGameTargetsInMap]);

  const visibleProfiles = specificGroups.filter((group) => groupMatches(group, search));
  const enabledTargets = specificGroups
    .filter((group) => isEnabled(group.target, enabledMap))
    .map((g) => g.target);

  useEffect(() => {
    let alive = true;
    let timer: number;
    let initialized = false;
    async function poll() {
      try {
        const snapshot = await fetchWsStatus();
        if (!alive) return;
        setStatus(snapshot);
        if (!initialized) {
          const [list, rights] = await Promise.all([fetchPresets(), snapshot.platform === "windows" ? null : fetchPrivilege()]);
          if (!alive) return;
          if (list.length === 0) throw new Error("Каталог профилей пуст. Проверьте файлы приложения.");
          setPresets(list);
          setPrivilege(rights);
          initialized = true;
        }
        setPollError("");
      } catch (e) {
        initialized = false;
        if (alive) {
          setStatus(null);
          setPrivilege(null);
          setPollError(e instanceof TypeError ? "Проверьте, запущен ли primecore-server. Повторяю подключение…" : (e as Error).message);
        }
      }
      if (alive) timer = window.setTimeout(poll, STATUS_POLL_MS);
    }
    void poll();
    return () => { alive = false; window.clearTimeout(timer); };
  }, []);

  useEffect(() => {
    if (!visible) return;
    let alive = true;
    let timer: number;
    async function pollLogs() {
      try {
        const data = await fetchWsLogs(logTotalRef.current);
        if (!alive) return;
        if (data.total < logTotalRef.current) {
          logTotalRef.current = 0;
          setLogLines([]);
        } else {
          logTotalRef.current = data.total;
          if (data.lines.length) setLogLines((prev) => [...prev, ...data.lines].slice(-LOG_KEEP));
        }
        setDropped(data.dropped > 0 ? data.dropped : null);
      } catch {
        // При восстановлении связи продолжим с последней полученной строки.
      }
      if (alive) timer = window.setTimeout(pollLogs, LOG_POLL_MS);
    }
    void pollLogs();
    return () => { alive = false; window.clearTimeout(timer); };
  }, [visible]);

  const startRef = useRef<() => Promise<void>>();
  const stopRef = useRef<() => Promise<boolean>>();

  const restart = useCallback(async () => {
    if (!(await stopRef.current?.())) return;
    await new Promise((r) => setTimeout(r, 250));
    if (startRef.current) await startRef.current();
  }, []);

  const toggleExcludeGames = useCallback(async () => {
    const next = !excludeGames;
    try {
      const result = await settingsBridge().save({ excludeGames: next });
      if (!result.ok) throw new Error(result.error || "Не удалось сохранить игровой фильтр.");
      window.dispatchEvent(new CustomEvent("pp:settings-changed", { detail: { excludeGames: next } }));
      setAutoNote(next ? "Игровой фильтр включён." : "Игровой фильтр выключен.");
      if (status?.running) await restart();
    } catch (e) {
      setError((e as Error).message);
    }
  }, [excludeGames, status?.running, restart]);

  const toggleGroup = useCallback(
    async (target: string) => {
      if (excludeGames && isGameTarget(target)) {
        setAutoNote(
          `Игровой фильтр активен: сервис «${target}» защищён от перехвата и направляется напрямую.`,
        );
        return;
      }
      if (findServiceMatch(target) && !(await ensureWindowsAccess(false))) return;
      const next = !isEnabled(target, enabledMap);
      saveEnabled(target, next);
      void syncHostsForTarget(target, next);
      setEnabledMap((prev) => ({ ...prev, [target]: next }));
    },
    [enabledMap, excludeGames, syncHostsForTarget, status],
  );

  const setAllProfiles = useCallback(
    async (value: boolean) => {
      if (!(await ensureWindowsAccess(false))) return;
      const next: Record<string, boolean> = {};
      for (const group of specificGroups) {
        if (value && excludeGames && isGameTarget(group.target)) {
          next[group.target] = false;
          saveEnabled(group.target, false);
          void syncHostsForTarget(group.target, false);
          continue;
        }
        next[group.target] = value;
        saveEnabled(group.target, value);
        void syncHostsForTarget(group.target, value);
      }
      setEnabledMap((prev) => ({ ...prev, ...next }));
    },
    [specificGroups, excludeGames, syncHostsForTarget, status],
  );

  const selectDns = useCallback(
    async (target: string, providerId: DnsProviderId) => {
      try {
        const match = findServiceMatch(target);
        if (match && (isEnabled(target, enabledMap) || providerId === "system") && !(await ensureWindowsAccess(false))) return;
        const domains = match ? match.domains : [targetProbe(target)];
        const res = await resolveTargetDns(target, providerId, domains);
        setDnsMap((prev) => ({ ...prev, [target]: res }));
        if (providerId === "system") {
          await syncHostsForTarget(target, false);
        } else if (isEnabled(target, enabledMap)) {
          await syncHostsForTarget(target, true, res);
        }
      } catch (error) {
        setError(`DNS (${target}): ${(error as Error).message}`);
      }
    },
    [enabledMap, syncHostsForTarget, status],
  );

  const testDns = useCallback(
    async (target: string) => {
      setError("");
      setTestingDnsTarget(target);
      try {
        const match = findServiceMatch(target);
        const saved = dnsMap[target]?.providerId;
        const current = !saved || saved === "warp" ? "auto" : saved;
        const domains = match ? match.domains : [targetProbe(target)];
        const res = await resolveTargetDns(target, current, domains);
        setDnsMap((prev) => ({ ...prev, [target]: res }));
      } catch (error) {
        setError(`DNS (${target}): ${(error as Error).message}`);
      } finally {
        setTestingDnsTarget(null);
      }
    },
    [dnsMap],
  );

  const toggleWarpForTarget = useCallback(
    async (target: string) => {
      setChangingWarp(true);
      const currentlyInWarp = warpFallbackTargets.includes(target);
      const nextWarpTargets = currentlyInWarp
        ? warpFallbackTargets.filter((t) => t !== target)
        : [...warpFallbackTargets, target];
      setError("");
      setAutoNote("");
      try {
        await applyWarpTargets(nextWarpTargets);
        if (currentlyInWarp) {
          const domains = findServiceMatch(target)?.domains ?? [targetProbe(target)].filter(Boolean);
          const dns = await resolveTargetDns(target, "auto", domains);
          setDnsMap((prev) => ({ ...prev, [target]: dns }));
          if (isEnabled(target, enabledMap) && !(await syncHostsForTarget(target, true, dns))) return;
          setAutoNote(`Сервис ${target} убран из маршрутизации через Cloudflare WARP.`);
        } else {
          if (!(await syncHostsForTarget(target, false))) {
            await applyWarpTargets(warpFallbackTargets);
            return;
          }
          const dns: TargetDnsState = { providerId: "warp", lastTested: Date.now(), status: "ok" };
          saveTargetDns(target, dns);
          setDnsMap((prev) => ({ ...prev, [target]: dns }));
          setAutoNote(`Сервис ${target} направлен через раздельный WARP-туннель.`);
        }
      } catch (error) {
        setError(`WARP (${target}): ${(error as Error).message}`);
      } finally {
        setChangingWarp(false);
      }
    },
    [warpFallbackTargets, applyWarpTargets, enabledMap, syncHostsForTarget],
  );

  const chosenFor = useCallback(
    (group: PresetGroup): string => {
      void rankingVersion;
      return getBestProfileForTarget(group.target, group.presets, avoidGamePorts, safeCatalogPresets);
    },
    [rankingVersion, avoidGamePorts, safeCatalogPresets],
  );

  const getTop5 = useCallback(
    (target: string, groupPresets: PresetInfo[]): ProfileScore[] => {
      void rankingVersion;
      return getTop5Profiles(target, groupPresets, avoidGamePorts, safeCatalogPresets);
    },
    [rankingVersion, avoidGamePorts, safeCatalogPresets],
  );

  const selectPreset = useCallback(
    async (target: string, presetName: string) => {
      const group =
        specificGroups.find((g) => g.target === target) ||
        groups.find((g) => g.target === target);
      if (!group) return;
      setActiveProfileInTop5(target, presetName, group.presets, avoidGamePorts, safeCatalogPresets);
      setRankingVersion((v) => v + 1);
      if (status?.running && isEnabled(target, enabledMap)) {
        try {
          await stopWs();
          await new Promise((r) => setTimeout(r, 350));
          const activeGroups = specificGroups.filter((g) => isEnabled(g.target, enabledMap));
          const newNames = [
            ...new Set(
              activeGroups
                .map((g) =>
                  g.target === target
                    ? presetName
                    : getBestProfileForTarget(
                        g.target,
                        g.presets,
                        avoidGamePorts,
                        safeCatalogPresets,
                      ),
                )
                .filter(Boolean),
            ),
          ];
          if (newNames.length > 0 && await startWithNames(newNames)) {
            setAutoNote(
              `Профиль для ${target} переключён на «${presetName}» и применён к активному обходу.`,
            );
          }
        } catch (e) {
          setError(String((e as Error).message));
        }
      }
    },
    [specificGroups, groups, avoidGamePorts, safeCatalogPresets, status?.running, enabledMap],
  );

  const benchmarkTop5 = useCallback(
    async (target: string) => {
      if (benchmarkingTarget) return;
      const group =
        specificGroups.find((g) => g.target === target) ||
        groups.find((g) => g.target === target);
      if (!group) return;

      const custom = customServices.find((c) => c.name.toLowerCase() === target.toLowerCase());
      const probeDomain = (custom && custom.domains[0]) || targetProbe(target);
      if (!probeDomain) {
        setError(`Для сервиса «${target}» не задан домен для живой проверки.`);
        return;
      }

      if (!status || autoRunningRef.current || !(await ensureWindowsAccess(false))) return;
      if (needsPrompt && !(await runGrant())) return;

      const port = Math.floor(Number(qnum));
      if (!Number.isFinite(port) || port <= 0 || port > 65535) {
        setError("qnum должен быть числом от 1 до 65535");
        return;
      }

      const candidates = getTop5(target, group.presets);
      if (candidates.length === 0) return;

      setBenchmarkingTarget(target);
      setError("");
      setAutoNote(
        `Живой тест ${target}: проверяю ${candidates.length} профилей на ${probeDomain}…`,
      );

      const measurements: Array<{
        name: string;
        status: "ok" | "slow" | "failed";
        ms: number;
      }> = [];

      let restore: WsStatus | undefined;
      let testPid: number | undefined;
      try {
        const initial = await fetchWsStatus();
        if (initial.running) {
          if (!initial.names?.length) throw new Error("Не удалось определить текущие профили. Тест отменён.");
          await stopWs();
          restore = initial;
        }
        for (const candidate of candidates) {
          const test = await startWs([candidate.name], port, mode, avoidGamePorts);
          testPid = test.pid;
          await new Promise((resolve) => setTimeout(resolve, 500));
          const [item] = await probeSites([probeDomain], 3000, 2);
          const current = await fetchWsStatus();
          if (!current.running || current.pid !== testPid) throw new Error("Тестовый движок остановился или сменился.");
          await stopWs();
          testPid = undefined;
          measurements.push({ name: candidate.name, status: item.status === "blocked" ? "failed" : item.status, ms: item.ms ?? 9999 });
        }
        for (const m of measurements) {
          recordMeasuredProfileLatency(target, m.name, m.ms, m.status, group.presets, avoidGamePorts, safeCatalogPresets);
        }

        const okSorted = measurements
          .filter((m) => m.status === "ok")
          .sort((a, b) => a.ms - b.ms);
        const slowSorted = measurements
          .filter((m) => m.status === "slow")
          .sort((a, b) => a.ms - b.ms);
        const winner = okSorted[0] || slowSorted[0] || null;

        if (winner) {
          setActiveProfileInTop5(
            target,
            winner.name,
            group.presets,
            avoidGamePorts,
            safeCatalogPresets,
          );
        }


        const summary = measurements
          .map((m) =>
            m.status === "failed"
              ? `${m.name}: сбой`
              : `${m.name}: ${m.ms} мс${m.status === "slow" ? " (медл.)" : ""}`,
          )
          .join(" · ");
        if (winner) {
          setAutoNote(
            `Живой тест ${target} завершён. Лучший: «${winner.name}» (${winner.ms} мс). Замеры: ${summary}`,
          );
        } else {
          setAutoNote(
            `Живой тест ${target}: ни один из ${measurements.length} профилей не открыл ${probeDomain} (${summary}).`,
          );
        }
      } catch (e) {
        setAutoNote("");
        setError((e as Error).message);
      } finally {
        try {
          if (testPid !== undefined && (await fetchWsStatus()).pid === testPid) await stopWs();
          const restored = restore?.names ? await startWs(restore.names, restore.qnum ?? port, mode, avoidGamePorts) : null;
          const current = await fetchWsStatus();
          setStatus(current);
          if (restored && (!current.running || current.pid !== restored.pid)) throw new Error("Движок не запустился.");
        } catch (error) {
          setAutoNote("");
          setError((previous) => [previous, `Не удалось восстановить состояние обхода: ${(error as Error).message}`].filter(Boolean).join(" "));
        }
        setRankingVersion((v) => v + 1);
        setBenchmarkingTarget(null);
        setAwaitingGrant(false);
      }
    },
    [
      benchmarkingTarget,
      specificGroups,
      groups,
      customServices,
      status,
      privilege,
      qnum,
      mode,
      getTop5,
      avoidGamePorts,
      safeCatalogPresets,
    ],
  );

  const triggerFailover = useCallback(
    async (target: string) => {
      const group =
        specificGroups.find((g) => g.target === target) ||
        groups.find((g) => g.target === target);
      if (!group || group.presets.length < 2) return;
      const currentActive = chosenFor(group);
      const result = reportProfileFailure(
        target,
        currentActive,
        group.presets,
        avoidGamePorts,
        safeCatalogPresets,
      );
      if (result) {
        setRankingVersion((v) => v + 1);
        setAutoNote(
          `Для ${target} выбран резервный профиль «${result.nextBestProfile}».`,
        );
        if (status?.running && isEnabled(target, enabledMap)) {
          try {
            await stopWs();
            await new Promise((r) => setTimeout(r, 400));
            const activeGroups = specificGroups.filter((g) => isEnabled(g.target, enabledMap));
            const newNames = [
              ...new Set(
                activeGroups
                  .map((g) => (g.target === target ? result.nextBestProfile : chosenFor(g)))
                  .filter(Boolean),
              ),
            ];
            await startWithNames(newNames);
          } catch (e) {
            setError(String((e as Error).message));
          }
        }
      }
    },
    [specificGroups, groups, chosenFor, avoidGamePorts, safeCatalogPresets, status?.running, enabledMap],
  );

  const clearLog = useCallback(() => {
    setLogLines([]);
    setDropped(null);
  }, []);

  async function runGrant(): Promise<boolean> {
    setGranting(true);
    setError("");
    try {
      await grantPrivilege();
      setPrivilege((prev) => (prev ? { ...prev, granted: true, needs_prompt: false } : prev));
      return true;
    } catch (e) {
      const err = e as Error;
      setError(err.name === "TimeoutError" ? "Не дождались подтверждения пароля (90 с)" : String(err.message));
      return false;
    } finally {
      setGranting(false);
    }
  }

  async function startWithNames(names: string[]) {
    const port = Math.floor(Number(qnum));
    if (!Number.isFinite(port) || port <= 0 || port > 65535) {
      setError("qnum должен быть числом от 1 до 65535");
      return;
    }
    setStarting(true);
    setError("");
    try {
      if (!(await ensureWindowsAccess(true))) return;
      if (needsPrompt) {
        setAwaitingGrant(true);
        const granted = await runGrant();
        setAwaitingGrant(false);
        if (!granted) return;
      }
      const started = await startWs(names, port, mode, avoidGamePorts);
      const current = await fetchWsStatus();
      setStatus(current);
      if (!current.running || current.pid !== started.pid) throw new Error("Движок завершился или сменился после запуска. Проверьте журнал.");
      return true;
    } catch (e) {
      const err = e as WsStartError;
      setError(String(err.message));
      if (err.tail) {
        const lines = err.tail
          .split("\n")
          .filter((line) => line.length > 0)
          .map((line) => `[запуск] ${line}`);
        if (lines.length > 0) setLogLines((prev) => [...prev, ...lines].slice(-LOG_KEEP));
      }
      if (!(err instanceof WsStartError) || err.status !== 400) return;
      for (const target of enabledTargets) {
        const group = specificGroups.find((g) => g.target === target);
        if (group && group.presets.length > 1) {
          const current = chosenFor(group);
          if (names.includes(current) && err.message.includes(current)) {
            const failover = reportProfileFailure(
              target,
              current,
              group.presets,
              avoidGamePorts,
              safeCatalogPresets,
            );
            if (failover) {
              setRankingVersion((v) => v + 1);
              setAutoNote(
                `Профиль «${failover.failedProfile}» не подошёл для ${target}. Выбран «${failover.nextBestProfile}». Нажмите «Включить» ещё раз.`,
              );
              break;
            }
          }
        }
      }
    } finally {
      setStarting(false);
      setAwaitingGrant(false);
    }
  }

  async function ensureWindowsAccess(resume: boolean): Promise<boolean> {
    if (!status || status.root === null) {
      setError(status?.privilege_error || (!status ? "Ядро недоступно." : "Не удалось определить права ядра."));
      return false;
    }
    if (status.platform !== "windows" || status.root) return true;
    setElevating(true);
    setError("");
    try {
      return await requestAdmin(resume);
    } catch (error) {
      setError(`Не удалось запросить права администратора: ${(error as Error).message}`);
      return false;
    } finally {
      setElevating(false);
    }
  }

  async function start() {
    if (!status || pollError || presets.length === 0) return;
    if (benchmarkingTarget) return;
    const activeGroups = specificGroups
      .filter((group) => {
        if (excludeGames && isGameTarget(group.target)) return false;
        if (profileMode === "auto" && effectiveExcludedTargetSet.has(group.target)) return false;
        return true;
      })
      .filter((group) => isEnabled(group.target, enabledMap));
    if (profileMode === "auto") {
      const tuneStale =
        lastFullTuneTime === null ||
        Date.now() - lastFullTuneTime > checkIntervalMinutes * 60_000;
      if (tuneStale || activeGroups.length === 0) {
        await runAutoPick({ autoStart: true, forceFull: true });
        return;
      }
      const names = [...new Set(activeGroups.map(chosenFor).filter(Boolean))];
      await startWithNames(names);
      return;
    }
    if (activeGroups.length === 0) {
      setError("Выберите хотя бы один сервис или нажмите «Автоопределение блокировок»");
      return;
    }
    const names = [...new Set(activeGroups.map(chosenFor).filter(Boolean))];
    await startWithNames(names);
  }

  async function stop() {
    setStopping(true);
    setError("");
    try {
      await stopWs();
      const current = await fetchWsStatus();
      setStatus(current);
      if (current.running) throw new Error("Движок всё ещё работает. Проверьте журнал.");
      if (warpFallbackTargets.length > 0) await stopWarpTunnel();
      rememberWarpTargets([]);
      return true;
    } catch (e) {
      setError(String((e as Error).message));
      return false;
    } finally {
      setStopping(false);
    }
  }

  startRef.current = start;
  stopRef.current = stop;

  async function runAutoPick(options?: { autoStart?: boolean; forceFull?: boolean }) {
    if (benchmarkingTarget) return;
    if (autoRunningRef.current) {
      if (options?.autoStart) pendingAutoStartRef.current = true;
      if (options?.forceFull) pendingForceFullRef.current = true;
      return;
    }

    if (!status || pollError) return;
    if ((options?.autoStart || options?.forceFull) && !(await ensureWindowsAccess(true))) return;
    const isTargetExcluded = (target: string) =>
      (excludeGames && isGameTarget(target)) || effectiveExcludedTargetSet.has(target);

    const probeTargets = specificGroups.filter((group) => !isTargetExcluded(group.target));
    const forceFull = Boolean(options?.forceFull);
    const wasRunningInitially = Boolean(status.running);
    if (wasRunningInitially && !status.names?.length) {
      setError("Не удалось определить текущие профили. Автоподбор отменён.");
      return;
    }
    const isCurrentlyRunning = wasRunningInitially && !forceFull;
    const targetsToCheck = isCurrentlyRunning
      ? probeTargets.filter((group) => isEnabled(group.target, enabledMap))
      : probeTargets;

    const probes = targetsToCheck
      .map((group) => {
        const custom = customServices.find(
          (c) => c.name.toLowerCase() === group.target.toLowerCase(),
        );
        const domain =
          custom && custom.domains[0] ? custom.domains[0] : targetProbe(group.target);
        return { target: group.target, domain };
      })
      .filter((item) => item.domain !== "");

    if (probes.length === 0) {
      if (isCurrentlyRunning) {
        setLastCheckTime(Date.now());
        setNextCheckSeconds(checkIntervalMinutes * 60);
        setAutoNote("Активных сервисов для проверки нет.");
      }
      return;
    }

    autoRunningRef.current = true;
    setAutoRunning(true);
    setError("");
    setAutoNote("");
    setAutoProgress({ done: 0, total: probes.length });
    let trialPid: number | undefined;
    let removedInitial = false;
    const stopTrial = async () => {
      await stopWs();
      if (wasRunningInitially) removedInitial = true;
      trialPid = undefined;
    };
    try {
      if (forceFull && wasRunningInitially) {
        setAutoNote("Останавливаю текущий обход для полного переподбора конфигов и DNS…");
        await stopTrial();
        await new Promise((r) => setTimeout(r, 300));
        setStatus(await fetchWsStatus());
      }

      const tuneConfigsAndWarp = async (params: {
        targetsToTune: string[];
        allTargetNames: string[];
        initialLocked: Record<string, string>;
        existingWarpTargets: string[];
        domainByTarget: Record<string, string>;
        markFullTune: boolean;
      }) => {
        const {
          targetsToTune,
          allTargetNames,
          initialLocked,
          existingWarpTargets,
          domainByTarget,
          markFullTune,
        } = params;

        if (needsPrompt) {
          setAwaitingGrant(true);
          const granted = await runGrant();
          setAwaitingGrant(false);
          if (!granted) return;
        }

        const port = Math.floor(Number(qnum));
        if (!Number.isFinite(port) || port <= 0 || port > 65535) {
          setError("qnum должен быть числом от 1 до 65535");
          return;
        }

        const candidatesByTarget: Record<string, string[]> = {};
        for (const target of targetsToTune) {
          const group = probeTargets.find((g) => g.target === target);
          if (!group) continue;
          candidatesByTarget[target] = getOrderedPresetCandidates(
            target,
            group.presets,
            avoidGamePorts,
            safeCatalogPresets,
          );
        }

        const maxRounds = Math.min(
          MAX_AUTO_CONFIG_ROUNDS,
          Math.max(1, ...targetsToTune.map((t) => candidatesByTarget[t]?.length || 0)),
        );
        const lockedPreset: Record<string, string> = { ...initialLocked };
        let stillFailing: string[] = [...targetsToTune];

        for (let r = 0; r < maxRounds && stillFailing.length > 0; r += 1) {
          const testedPreset: Record<string, string> = {};
          const namesSet = new Set<string>(Object.values(lockedPreset));
          for (const t of stillFailing) {
            const list = candidatesByTarget[t] || [];
            const cand = list[r] ?? list[list.length - 1];
            if (cand) {
              testedPreset[t] = cand;
              namesSet.add(cand);
            }
          }
          const names = [...namesSet];
          if (names.length === 0) break;

          if (r > 0 || isCurrentlyRunning) {
            await stopTrial();
            await new Promise((rWait) => setTimeout(rWait, 250));
          }

          setAutoNote(
            `Шаг 2/3 (конфиг ${r + 1}/${maxRounds}): тестирую стратегии для ${stillFailing.join(", ")}…`,
          );

          const test = await startWs(names, port, mode, avoidGamePorts);
          trialPid = test.pid;
          await new Promise((rWait) => setTimeout(rWait, 400));

          const failingDomains = stillFailing
            .map((t) => domainByTarget[t])
            .filter(Boolean);
          const roundResults = await probeSites(failingDomains, 2000, 1);
          if ((await fetchWsStatus()).pid !== test.pid) throw new Error("Во время проверки движок остановился или сменился.");
          const roundResultMap = new Map<string, SiteCheckResult>();
          for (const item of roundResults) {
            roundResultMap.set(item.domain.toLowerCase(), item);
          }

          const nextStillFailing: string[] = [];
          for (const t of stillFailing) {
            const domain = domainByTarget[t];
            const group = probeTargets.find((g) => g.target === t);
            const presetName = testedPreset[t];
            const check = domain ? roundResultMap.get(domain.toLowerCase()) : undefined;
            if (!check) throw new Error(`Нет результата проверки для ${t}.`);
            const statusVal = check.status === "blocked" ? "failed" : check.status;
            const msVal = check.ms ?? 9999;

            if (group && presetName) {
              recordMeasuredProfileLatency(
                t,
                presetName,
                msVal,
                statusVal,
                group.presets,
                avoidGamePorts,
                safeCatalogPresets,
              );
            }

            if (statusVal === "ok" && presetName) {
              lockedPreset[t] = presetName;
              if (group) {
                setActiveProfileInTop5(
                  t,
                  presetName,
                  group.presets,
                  avoidGamePorts,
                  safeCatalogPresets,
                );
              }
            } else {
              nextStillFailing.push(t);
            }
          }

          stillFailing = nextStillFailing;
          setRankingVersion((v) => v + 1);
          const unlockedCount = targetsToTune.length - stillFailing.length;
          setAutoNote(
            `Шаг 2/3 (конфиг ${r + 1}/${maxRounds}): разблокировано ${unlockedCount}/${targetsToTune.length}…`,
          );

          if (stillFailing.length === 0) break;
        }

        // Применяем итоговый набор DPI-конфигов и выполняем финальную проверку ВСЕХ targetsToTune,
        // чтобы отследить конфликты слияния пресетов (например YouTube/LinkedIn после добавления следующего конфига).
        let finalLockedNames = [...new Set(Object.values(lockedPreset).filter(Boolean))];
        if (stillFailing.length > 0) {
          await stopTrial();
          if (finalLockedNames.length > 0) {
            await new Promise((rWait) => setTimeout(rWait, 250));
            trialPid = (await startWs(finalLockedNames, port, mode, avoidGamePorts)).pid;
          }
        }

        if (finalLockedNames.length > 0) {
          await new Promise((rWait) => setTimeout(rWait, 400));
          const allVerifyDomains = targetsToTune.map((t) => domainByTarget[t]).filter(Boolean);
          setAutoNote("Проверяю итоговую совместимость выбранных DPI-конфигов…");
          const finalResults = await probeSites(allVerifyDomains, 2500, 1);
          if (finalResults.length > 0) {
            const finalMap = new Map<string, SiteCheckResult>();
            for (const item of finalResults) {
              finalMap.set(item.domain.toLowerCase(), item);
            }
            let brokeAfterMerge = false;
            const failingSet = new Set(stillFailing);
            for (const t of targetsToTune) {
              const domain = domainByTarget[t];
              const check = domain ? finalMap.get(domain.toLowerCase()) : undefined;
              if (!check || check.status !== "ok") {
                if (lockedPreset[t]) {
                  delete lockedPreset[t];
                  brokeAfterMerge = true;
                }
                if (!failingSet.has(t)) {
                  failingSet.add(t);
                  stillFailing.push(t);
                }
              }
            }
            if (brokeAfterMerge) {
              const survivingNames = [
                ...new Set(Object.values(lockedPreset).filter(Boolean)),
              ];
              await stopTrial();
              if (survivingNames.length > 0) {
                await new Promise((rWait) => setTimeout(rWait, 250));
                trialPid = (await startWs(survivingNames, port, mode, avoidGamePorts)).pid;
              }
              finalLockedNames = survivingNames;
            }
          }
        }

        const current = await fetchWsStatus();
        setStatus(current);
        if (finalLockedNames.length && (!current.running || current.pid !== trialPid)) throw new Error("Движок остановился после проверки.");
        if (stillFailing.length === 0) {
          if (warpFallbackTargets.length !== existingWarpTargets.length) await applyWarpTargets(existingWarpTargets);
          setAutoNote(
            `Автоподбор завершён: доступны все проверенные сервисы (${allTargetNames.length}).`,
          );
        } else if (autoWarpFallback) {
          const combinedWarpTargets = [
            ...new Set([...existingWarpTargets, ...stillFailing]),
          ];
          setAutoNote(`Шаг 3/3: проверяю WARP для ${stillFailing.join(", ")}…`);
          await applyWarpTargets(combinedWarpTargets);
          try {
            const synced = await Promise.all(stillFailing.map((t) => syncHostsForTarget(t, false)));
            if (synced.includes(false)) {
              await applyWarpTargets(existingWarpTargets);
              setAutoNote("");
              return;
            }
            await new Promise((resolve) => setTimeout(resolve, 1400));
            const checks = await probeSites(stillFailing.map((t) => domainByTarget[t]), 4000, 2);
            const verified = stillFailing.filter((_, i) => checks[i].status === "ok");
            const unavailable = stillFailing.filter((_, i) => checks[i].status !== "ok");
            if (unavailable.length) await applyWarpTargets([...existingWarpTargets, ...verified]);
            const patch: Record<string, TargetDnsState> = {};
            for (const t of verified) {
              patch[t] = { providerId: "warp", lastTested: Date.now(), status: "ok" };
              saveTargetDns(t, patch[t]);
            }
            setDnsMap((prev) => ({ ...prev, ...patch }));
            const parts = [];
            const dpi = targetsToTune.filter((t) => !stillFailing.includes(t));
            if (dpi.length) parts.push(`DPI: ${dpi.join(", ")}`);
            if (verified.length) parts.push(`WARP: ${verified.join(", ")}`);
            if (unavailable.length) parts.push(`недоступны: ${unavailable.join(", ")}`);
            setAutoNote(`Автоподбор завершён: ${parts.join(" · ")}.`);
          } catch (error) {
            try {
              await applyWarpTargets(existingWarpTargets);
            } catch (restoreError) {
              throw new Error(`${(error as Error).message} Не удалось восстановить WARP: ${(restoreError as Error).message}`);
            }
            throw error;
          }
        } else {
          const dpiUnlocked = targetsToTune.filter((t) => !stillFailing.includes(t));
          setAutoNote(
            dpiUnlocked.length > 0
              ? `DPI разблокировал: ${dpiUnlocked.join(", ")}. Непробиваемые сервисы (${stillFailing.join(", ")}) можно направить через WARP вручную.`
              : `DPI-конфиги не пробили ${stillFailing.join(", ")}. Включите авто-WARP или направьте сервис через WARP вручную.`,
          );
        }

        trialPid = undefined;
        removedInitial = false;
        if (markFullTune) {
          setLastFullTuneTime(Date.now());
        }
      };

      setAutoNote("Шаг 1/3: проверяю доступность сервисов и подбираю чистый DNS…");
      const results = await probeSites(probes.map((item) => item.domain), 2200, 1, (done) => {
        setAutoProgress({ done, total: probes.length });
      });

      const domainByTarget: Record<string, string> = {};
      for (const item of probes) {
        domainByTarget[item.target] = item.domain;
      }

      if (isCurrentlyRunning) {
        // Обход уже работает: проверяем деградацию ("blocked" или "slow")
        const degradedDomains = new Set(
          results.filter((item) => item.status !== "ok").map((item) => item.domain),
        );
        const degradedTargets = probes
          .filter((item) => degradedDomains.has(item.domain))
          .map((item) => item.target);

        setLastCheckTime(Date.now());
        setNextCheckSeconds(checkIntervalMinutes * 60);

        if (degradedTargets.length === 0) {
          setAutoNote(
            `Проверка качества обходов завершена: все ${probes.length} защищённых сервисов работают быстро и стабильно.`,
          );
          return;
        }

        const initialLocked: Record<string, string> = {};
        const existingWarp: string[] = [];
        for (const group of probeTargets) {
          if (!isEnabled(group.target, enabledMap)) continue;
          if (degradedTargets.includes(group.target)) continue;
          if (warpFallbackTargets.includes(group.target)) {
            existingWarp.push(group.target);
            continue;
          }
          const best = getBestProfileForTarget(
            group.target,
            group.presets,
            avoidGamePorts,
            safeCatalogPresets,
          );
          if (best) initialLocked[group.target] = best;
        }

        await tuneConfigsAndWarp({
          targetsToTune: degradedTargets,
          allTargetNames: probes.map((p) => p.target),
          initialLocked,
          existingWarpTargets: existingWarp,
          domainByTarget,
          markFullTune: true,
        });
        return;
      }

      // Фаза 1: определяем заблокированные сервисы и параллельно подбираем чистый DNS
      const blocked = new Set(
        results.filter((item) => item.status !== "ok").map((item) => item.domain),
      );
      const picked = probes
        .filter((item) => blocked.has(item.domain))
        .map((item) => item.target);

      const next: Record<string, boolean> = {};
      for (const group of specificGroups) {
        if (isTargetExcluded(group.target)) {
          next[group.target] = false;
        } else {
          next[group.target] = picked.includes(group.target);
        }
        saveEnabled(group.target, next[group.target]);
      }
      setEnabledMap(next);

      const updatedDnsMap = { ...dnsMap };
      await Promise.all(
        probes
          .filter((item) => next[item.target])
          .map(async (item) => {
            const match = findServiceMatch(item.target);
            const domains = match ? match.domains : [item.domain];
            const bench = await benchmarkAllDnsForDomains(domains);
            updatedDnsMap[item.target] = bench.state;
            saveTargetDns(item.target, bench.state);
          }),
      );
      setDnsMap(updatedDnsMap);

      setLastCheckTime(Date.now());
      setNextCheckSeconds(checkIntervalMinutes * 60);

      const shouldAutoStart = Boolean(
        options?.autoStart || pendingAutoStartRef.current || forceFull || pendingForceFullRef.current,
      );
      pendingAutoStartRef.current = false;
      pendingForceFullRef.current = false;

      if (!shouldAutoStart) {
        setAutoNote(
          picked.length > 0
            ? `Нужен обход: ${picked.join(", ")}. Нажмите «Включить», чтобы подобрать профили.`
            : "Все проверяемые сервисы доступны напрямую без блокировки — обход не требуется.",
        );
        return;
      }

      if (!options?.autoStart && !forceFull && !(await ensureWindowsAccess(true))) return;
      const synced = await Promise.all(specificGroups
        .filter(({ target }) => next[target] || isEnabled(target, enabledMap))
        .map(({ target }) => syncHostsForTarget(target, next[target], updatedDnsMap[target])));
      if (synced.includes(false)) {
        setAutoNote("");
        return;
      }
      if (picked.length === 0) {
        if (warpFallbackTargets.length) await applyWarpTargets([]);
        removedInitial = false;
        setLastFullTuneTime(Date.now());
        setAutoNote(
          "Все проверяемые сервисы доступны напрямую без блокировки — обход не требуется.",
        );
        return;
      }

      await tuneConfigsAndWarp({
        targetsToTune: picked,
        allTargetNames: picked,
        initialLocked: {},
        existingWarpTargets: [],
        domainByTarget,
        markFullTune: true,
      });
    } catch (e) {
      setAutoNote("");
      setError(String((e as Error).message));
    } finally {
      if (trialPid !== undefined || removedInitial) {
        try {
          if (trialPid !== undefined && (await fetchWsStatus()).pid === trialPid) await stopWs();
          const restored = removedInitial && status.names?.length
            ? await startWs(status.names, status.qnum ?? Number(qnum), mode, avoidGamePorts)
            : null;
          const current = await fetchWsStatus();
          setStatus(current);
          if (restored && (!current.running || current.pid !== restored.pid)) throw new Error("Движок не запустился.");
        } catch (error) {
          setError((previous) => `${previous} Не удалось восстановить обход: ${(error as Error).message}`);
        }
      }
      autoRunningRef.current = false;
      pendingAutoStartRef.current = false;
      pendingForceFullRef.current = false;
      setAutoRunning(false);
    }
  }

  const runAutoPickRef = useRef(runAutoPick);
  runAutoPickRef.current = runAutoPick;

  useEffect(() => {
    if (profileMode !== "auto") return;
    const interval = setInterval(() => setNextCheckSeconds((prev) => Math.max(0, prev - 1)), 1000);
    return () => clearInterval(interval);
  }, [profileMode]);

  useEffect(() => {
    if (profileMode !== "auto" || nextCheckSeconds > 0 || autoRunning || pollError) return;
    setNextCheckSeconds(checkIntervalMinutes * 60);
    void runAutoPickRef.current();
  }, [profileMode, nextCheckSeconds, checkIntervalMinutes, autoRunning, pollError]);

  useEffect(() => {
    if (
      profileMode === "auto" &&
      presets.length > 0 &&
      status !== null &&
      !pollError &&
      !status.running &&
      lastCheckTime === null &&
      !autoRunning &&
      !autostart &&
      !autoTriggeredRef.current
    ) {
      autoTriggeredRef.current = true;
      void runAutoPickRef.current();
    }
  }, [
    profileMode,
    presets.length,
    status,
    pollError,
    lastCheckTime,
    autoRunning,
    autostart,
  ]);

  useEffect(() => {
    const onForceFullTune = () => {
      if (!presets.length || !status || autoRunningRef.current) return;
      try {
        localStorage.removeItem("pp.restart_needed");
        localStorage.removeItem("pp.force_full_tune");
      } catch {
        // ignore
      }
      setEnabledMap(loadEnabled());
      setRankingVersion((v) => v + 1);
      autoTriggeredRef.current = true;
      chooseProfileMode("auto");
      void runAutoPickRef.current({ autoStart: true, forceFull: true });
    };
    window.addEventListener("pp:force-full-tune", onForceFullTune);
    return () => window.removeEventListener("pp:force-full-tune", onForceFullTune);
  }, [chooseProfileMode, presets.length, status]);

  useEffect(() => {
    if (presets.length === 0 || !status || autoRunning) return;
    let restartNeeded = false;
    let forceFullTune = false;
    try {
      if (localStorage.getItem("pp.restart_needed") === "1") {
        localStorage.removeItem("pp.restart_needed");
        restartNeeded = true;
      }
      if (localStorage.getItem("pp.force_full_tune") === "1") {
        localStorage.removeItem("pp.force_full_tune");
        forceFullTune = true;
      }
    } catch {
      // ignore
    }
    if (restartNeeded || forceFullTune) {
      if (elevationBridge()?.restricted) {
        setError("Автоматический перезапуск отменён: нужны права администратора.");
        return;
      }
      setEnabledMap(loadEnabled());
      setRankingVersion((v) => v + 1);
      if (forceFullTune) {
        autoTriggeredRef.current = true;
        chooseProfileMode("auto");
        void runAutoPickRef.current({ autoStart: true, forceFull: true });
      } else {
        chooseProfileMode("profiles");
        if (status.running) {
          void restart();
        } else {
          void start();
        }
      }
    }
  }, [presets.length, status, chooseProfileMode, autoRunning, restart]);

  useEffect(() => {
    elevationBridge()
      ?.takeAutostart()
      .then((flag) => flag && setElevatedStart(true))
      .catch((error) => setError(`Не удалось восстановить запуск: ${error.message}`));
  }, []);

  useEffect(() => {
    if (!autostart || presets.length === 0 || !status || pollError || benchmarkingTarget || starting || elevating) return;
    if (startRequested) onConsumed();
    setElevatedStart(false);
    if (!status.running) void start();
  });

  useEffect(() => {
    if (error || pollError) elevationBridge()?.showFailure();
  }, [error, pollError]);

  const running = status?.running ?? false;
  const busy = starting || stopping || granting || awaitingGrant || elevating || changingWarp || Boolean(benchmarkingTarget);
  const needsPrompt = Boolean(status && status.platform !== "windows" && privilege?.needs_prompt && !privilege.granted);
  const platformKnown = Boolean(status);
  const isWindows = status ? status.platform === "windows" : true;
  const offline = !status && Boolean(pollError);
  const rightsGranted = Boolean(status?.root || (!isWindows && privilege?.granted));
  const rightsKnown = Boolean(status && (isWindows ? status.root !== null : privilege || status.root));
  const universalChosen = universalGroups.length > 0 ? chosenFor(universalGroups[0]) : "";

  return {
    presets,
    specificGroups,
    visibleProfiles,
    enabledTargets,
    hasUniversal,
    universalKnown,
    effectiveMode,
    profileMode,
    customServices,
    reloadCustomServices,
    warpFallbackTargets,
    changingWarp,
    toggleWarpForTarget,
    autoWarpFallback,
    onToggleAutoWarpFallback: toggleAutoWarpFallback,
    checkIntervalMinutes,
    nextCheckSeconds,
    lastCheckTime,
    autoBlockedCount,
    autoDirectCount,
    chooseProfileMode,
    search,
    setSearch,
    enabledMap,
    toggleGroup,
    setAllProfiles,
    excludeGames,
    toggleExcludeGames,
    excludedTargets,
    excludedApps,
    toggleExcludedTarget,
    toggleExcludedApp,
    clearExclusions,
    universalChosen,
    chosenFor,
    getTop5,
    selectPreset,
    triggerFailover,
    benchmarkTop5,
    benchmarkingTarget,
    autoRunning,
    autoProgress,
    autoNote,
    runAutoPick,
    qnum,
    setQnum,
    mode,
    setMode,
    dnsMap,
    selectDns: (target: string, providerId: DnsProviderId) => providerId === "warp" ? toggleWarpForTarget(target) : selectDns(target, providerId),
    testDns,
    testingDnsTarget,
    status,
    running,
    busy,
    stopping,
    granting,
    awaitingGrant,
    elevating,
    offline,
    platformKnown,
    isWindows,
    needsPrompt,
    rightsGranted,
    rightsKnown,
    runGrant,
    start,
    stop,
    restart,
    clearError: () => setError(""),
    error,
    pollError,
    logLines,
    dropped,
    clearLog,
  };
}

export type BypassModel = ReturnType<typeof useBypass>;
