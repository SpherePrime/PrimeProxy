import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  applyHosts,
  fetchCheckSites,
  fetchCheckStatus,
  fetchHostsFile,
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
  updateAllRankingsFromCheckResults,
} from "./profileRanking";
import { CustomService, readCustomServices } from "./customServices";
import {
  benchmarkAllDnsForDomains,
  DnsProviderId,
  loadTargetDnsMap,
  resolveTargetDns,
  saveTargetDns,
  TargetDnsState,
} from "./targetDns";
import { AppSettings, elevationBridge, settingsBridge } from "../../electronBridge";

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

export function useBypass() {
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
  const [autostart, setAutostart] = useState(false);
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
  const [warpFallbackTargets, setWarpFallbackTargets] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem("primebypass_warp_fallback");
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });

  const toggleWarpFallback = useCallback((target: string) => {
    setWarpFallbackTargets((prev) => {
      const next = prev.includes(target) ? prev.filter((t) => t !== target) : [...prev, target];
      try {
        localStorage.setItem("primebypass_warp_fallback", JSON.stringify(next));
      } catch (_) {}
      return next;
    });
  }, []);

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
    async (target: string, enable: boolean, overrideIp?: string) => {
      try {
        const match = findServiceMatch(target);
        if (!match) return;
        const fileData = await fetchHostsFile();
        const currentRows = fileData.managed_rows || [];

        let nextRows: [string, string][] = [];
        if (enable) {
          let ipToUse = overrideIp;
          if (!ipToUse) {
            const targetDns = dnsMap[target] || loadTargetDnsMap()[target];
            if (targetDns?.providerId === "warp" || targetDns?.providerId === "system") {
              ipToUse = undefined;
            } else if (targetDns?.lastResolvedIp) {
              ipToUse = targetDns.lastResolvedIp;
            } else {
              const res = await resolveTargetDns(
                target,
                targetDns?.providerId || "auto",
                match.domains,
              );
              ipToUse = res.lastResolvedIp;
            }
          }

          const domainSet = new Set(match.domains);
          nextRows = currentRows.filter(([d]) => !domainSet.has(d));
          if (ipToUse) {
            for (const domain of match.domains) {
              nextRows.push([domain, ipToUse]);
            }
          }
        } else {
          const toRemove = new Set(match.domains);
          nextRows = currentRows.filter(([d]) => !toRemove.has(d));
        }
        await applyHosts(nextRows, true);
      } catch (e) {
        console.warn("Hosts sync note:", (e as Error).message);
      }
    },
    [dnsMap],
  );

  const disableGameTargetsInMap = useCallback(() => {
    setEnabledMap((prevMap) => {
      const nextMap = { ...prevMap };
      let changed = false;
      for (const target of Object.keys(nextMap)) {
        if (isGameTarget(target) && nextMap[target]) {
          nextMap[target] = false;
          saveEnabled(target, false);
          void syncHostsForTarget(target, false);
          changed = true;
        }
      }
      for (const game of GAME_TARGETS) {
        if (isEnabled(game, prevMap)) {
          nextMap[game] = false;
          saveEnabled(game, false);
          void syncHostsForTarget(game, false);
          changed = true;
        }
      }
      return changed ? nextMap : prevMap;
    });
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
    settingsBridge()
      .get()
      .then((s) => {
        const mins = s.checkIntervalMinutes || 60;
        setCheckIntervalMinutes(mins);
        setNextCheckSeconds(mins * 60);
        const exGames = Boolean(s.excludeGames);
        setExcludeGames(exGames);
        saveExcludeGames(exGames);
        if (exGames) {
          disableGameTargetsInMap();
          setRankingVersion((v) => v + 1);
        }
      })
      .catch(() => undefined);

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
          disableGameTargetsInMap();
        }
        setRankingVersion((v) => v + 1);
        setLastFullTuneTime(null);
      }
    };

    window.addEventListener("pp:settings-changed", onSettingsChanged);
    return () => window.removeEventListener("pp:settings-changed", onSettingsChanged);
  }, [disableGameTargetsInMap]);

  const visibleProfiles = specificGroups.filter((group) => groupMatches(group, search));
  const enabledTargets = specificGroups
    .filter((group) => isEnabled(group.target, enabledMap))
    .map((g) => g.target);

  useEffect(() => {
    let alive = true;
    fetchPresets()
      .then((list) => alive && setPresets(list))
      .catch((e) => alive && setPollError(String(e.message)));
    fetchPrivilege()
      .then((info) => alive && setPrivilege(info))
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    let alive = true;
    const pollStatus = () =>
      fetchWsStatus()
        .then((s) => {
          if (!alive) return;
          setStatus(s);
          setPollError("");
        })
        .catch((e) => alive && setPollError(String(e.message)));
    const pollLogs = () =>
      fetchWsLogs(logTotalRef.current)
        .then((data) => {
          if (!alive) return;
          logTotalRef.current = data.total;
          setDropped(data.dropped > 0 ? data.dropped : null);
          if (data.lines.length > 0) setLogLines((prev) => [...prev, ...data.lines].slice(-LOG_KEEP));
        })
        .catch(() => undefined);
    pollStatus();
    pollLogs();
    const statusTimer = setInterval(pollStatus, STATUS_POLL_MS);
    const logTimer = setInterval(pollLogs, LOG_POLL_MS);
    return () => {
      alive = false;
      clearInterval(statusTimer);
      clearInterval(logTimer);
    };
  }, []);

  const startRef = useRef<() => Promise<void>>();
  const stopRef = useRef<() => Promise<void>>();

  const restart = useCallback(async () => {
    if (stopRef.current) await stopRef.current();
    await new Promise((r) => setTimeout(r, 250));
    if (startRef.current) await startRef.current();
  }, []);

  const toggleExcludeGames = useCallback(() => {
    setExcludeGames((prev) => {
      const next = !prev;
      saveExcludeGames(next);
      void settingsBridge().save({ excludeGames: next });
      window.dispatchEvent(new CustomEvent("pp:settings-changed", { detail: { excludeGames: next } }));
      if (next) {
        setEnabledMap((prevMap) => {
          const nextMap = { ...prevMap };
          let changed = false;
          for (const target of Object.keys(nextMap)) {
            if (isGameTarget(target) && nextMap[target]) {
              nextMap[target] = false;
              saveEnabled(target, false);
              void syncHostsForTarget(target, false);
              changed = true;
            }
          }
          for (const game of GAME_TARGETS) {
            if (isEnabled(game, prevMap)) {
              nextMap[game] = false;
              saveEnabled(game, false);
              void syncHostsForTarget(game, false);
              changed = true;
            }
          }
          return changed ? nextMap : prevMap;
        });
        setAutoNote("Игровой фильтр включён: игры (Steam, Epic Games, Microsoft Store) и игровой трафик идут напрямую без перехвата.");
      } else {
        setAutoNote("Игровой фильтр выключен: обычный режим обхода.");
      }
      setRankingVersion((v) => v + 1);
      return next;
    });
    setLastFullTuneTime(null);
    if (status?.running) {
      setTimeout(() => {
        void restart();
      }, 100);
    }
  }, [syncHostsForTarget, status?.running, restart]);

  const toggleGroup = useCallback(
    (target: string) => {
      if (excludeGames && isGameTarget(target)) {
        setAutoNote(
          `Игровой фильтр активен: сервис «${target}» защищён от перехвата и направляется напрямую.`,
        );
        return;
      }
      setEnabledMap((prev) => {
        const next = !isEnabled(target, prev);
        saveEnabled(target, next);
        void syncHostsForTarget(target, next);
        return { ...prev, [target]: next };
      });
    },
    [excludeGames, syncHostsForTarget],
  );

  const setAllProfiles = useCallback(
    (value: boolean) => {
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
    [specificGroups, excludeGames, syncHostsForTarget],
  );

  const selectDns = useCallback(
    async (target: string, providerId: DnsProviderId) => {
      const match = findServiceMatch(target);
      const domains = match ? match.domains : [targetProbe(target)];
      const res = await resolveTargetDns(target, providerId, domains);
      setDnsMap((prev) => ({ ...prev, [target]: res }));
      if (providerId === "warp" || providerId === "system") {
        await syncHostsForTarget(target, false);
      } else if (isEnabled(target, enabledMap)) {
        await syncHostsForTarget(target, true, res.lastResolvedIp);
      }
    },
    [enabledMap, syncHostsForTarget],
  );

  const testDns = useCallback(
    async (target: string) => {
      setTestingDnsTarget(target);
      try {
        const match = findServiceMatch(target);
        const current = dnsMap[target]?.providerId || "auto";
        const domains = match ? match.domains : [targetProbe(target)];
        const res = await resolveTargetDns(target, current, domains);
        setDnsMap((prev) => ({ ...prev, [target]: res }));
        if (current === "warp" || current === "system") {
          await syncHostsForTarget(target, false);
        } else if (isEnabled(target, enabledMap)) {
          await syncHostsForTarget(target, true, res.lastResolvedIp);
        }
      } finally {
        setTestingDnsTarget(null);
      }
    },
    [dnsMap, enabledMap, syncHostsForTarget],
  );

  const toggleWarpForTarget = useCallback(
    async (target: string) => {
      const currentlyInWarp = warpFallbackTargets.includes(target);
      const nextWarpTargets = currentlyInWarp
        ? warpFallbackTargets.filter((t) => t !== target)
        : [...warpFallbackTargets, target];
      const excludedProcessNames = excludedApps.map((a) => a.name).filter(Boolean);

      if (currentlyInWarp) {
        setWarpFallbackTargets(nextWarpTargets);
        try {
          if (nextWarpTargets.length > 0) {
            localStorage.setItem("primebypass_warp_fallback", JSON.stringify(nextWarpTargets));
          } else {
            localStorage.removeItem("primebypass_warp_fallback");
          }
        } catch (_) {}

        if (nextWarpTargets.length === 0) {
          await stopWarpTunnel().catch(() => undefined);
        } else {
          const remainingDomains = getWarpDomainsForTargets(nextWarpTargets, customServices);
          await startWarpTunnel({
            mode: "split",
            domains: remainingDomains,
            excluded_processes: excludedProcessNames,
            proxy_port: 40000,
          }).catch(() => undefined);
        }

        const match = findServiceMatch(target);
        const domains = match ? match.domains : [targetProbe(target)].filter(Boolean);
        try {
          if (domains.length > 0) {
            const res = await resolveTargetDns(target, "auto", domains);
            setDnsMap((prev) => ({ ...prev, [target]: res }));
            if (isEnabled(target, enabledMap)) {
              await syncHostsForTarget(target, true, res.lastResolvedIp);
            }
          }
        } catch {
          // ignore
        }

        setAutoNote(`Сервис ${target} убран из маршрутизации через Cloudflare WARP.`);
        return;
      }

      await syncHostsForTarget(target, false);
      const warpDomains = getWarpDomainsForTargets(nextWarpTargets, customServices);

      let tunnelOk = false;
      let tunnelErr = "";
      setAutoNote(`Запускаю раздельный AmneziaWG WARP (только для ${nextWarpTargets.join(", ")})…`);
      try {
        const res = await startWarpTunnel({
          mode: "split",
          domains: warpDomains,
          excluded_processes: excludedProcessNames,
          proxy_port: 40000,
        });
        if (res.ok && res.running) {
          tunnelOk = true;
        } else {
          tunnelErr = res.error || res.last_error || "встроенный раздельный WARP-туннель не запустился";
        }
      } catch (e) {
        tunnelErr = String((e as Error).message || e);
      }

      if (!tunnelOk) {
        const msg =
          tunnelErr ||
          "Не удалось запустить раздельный туннель AmneziaWG WARP (остальные приложения не затронуты).";
        setError(msg);
        setAutoNote(`Не удалось направить ${target} через раздельный WARP: ${msg}`);
        return;
      }

      setWarpFallbackTargets(nextWarpTargets);
      try {
        localStorage.setItem("primebypass_warp_fallback", JSON.stringify(nextWarpTargets));
      } catch (_) {}

      const warpDnsState: TargetDnsState = {
        providerId: "warp",
        lastLatencyMs: 25,
        lastTested: Date.now(),
        status: "ok",
      };
      saveTargetDns(target, warpDnsState);
      setDnsMap((prev) => ({ ...prev, [target]: warpDnsState }));

      setAutoNote(
        `Сервис ${target} направлен через раздельный WARP-туннель (только выбранные домены + DoH DNS, остальные приложения идут напрямую).`,
      );
    },
    [warpFallbackTargets, customServices, excludedApps, enabledMap, syncHostsForTarget],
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
          if (newNames.length > 0) {
            await startWithNames(newNames);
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

      if (status && !status.root && status.platform === "windows") {
        const ready = await requestElevation();
        if (!ready) return;
      }
      if (privilege && privilege.needs_prompt && !privilege.granted) {
        setAwaitingGrant(true);
        const granted = await runGrant();
        setAwaitingGrant(false);
        if (!granted) {
          setError("Для живого теста профилей нужны права администратора.");
          return;
        }
      }

      const port = Math.floor(Number(qnum));
      if (!Number.isFinite(port) || port <= 0 || port > 65535) {
        setError("qnum должен быть числом от 1 до 65535");
        return;
      }

      const candidates = getTop5(target, group.presets).slice(0, 4);
      if (candidates.length === 0) return;

      const wasRunning = Boolean(status?.running);
      const otherNames = specificGroups
        .filter((g) => g.target !== target && isEnabled(g.target, enabledMap))
        .map((g) =>
          getBestProfileForTarget(g.target, g.presets, avoidGamePorts, safeCatalogPresets),
        )
        .filter(Boolean);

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

      try {
        for (let idx = 0; idx < candidates.length; idx += 1) {
          const candidate = candidates[idx];
          if (wasRunning || idx > 0) {
            await stopWs().catch(() => undefined);
            await new Promise((r) => setTimeout(r, 300));
          }

          const names = [...new Set([...otherNames, candidate.name])];
          try {
            await startWs(names, port, mode, avoidGamePorts);
          } catch {
            recordMeasuredProfileLatency(
              target,
              candidate.name,
              9999,
              "failed",
              group.presets,
              avoidGamePorts,
              safeCatalogPresets,
            );
            measurements.push({ name: candidate.name, status: "failed", ms: 9999 });
            continue;
          }

          await new Promise((r) => setTimeout(r, 500));

          let checkResults: SiteCheckResult[] = [];
          try {
            await fetchCheckSites([probeDomain]);
            let done = false;
            for (let poll = 0; poll < 50 && !done; poll += 1) {
              await new Promise((r) => setTimeout(r, 400));
              const checkStatus = await fetchCheckStatus();
              checkResults = checkStatus.results ?? [];
              done = checkStatus.done;
            }
          } catch {
            checkResults = [];
          }

          const item =
            checkResults.find((r) => r.domain.toLowerCase() === probeDomain.toLowerCase()) ||
            checkResults[0];
          const probeStatus: "ok" | "slow" | "failed" = !item
            ? "failed"
            : item.status === "ok"
              ? "ok"
              : item.status === "slow"
                ? "slow"
                : "failed";
          const measuredMs =
            item && typeof item.ms === "number"
              ? item.ms
              : probeStatus === "failed"
                ? 9999
                : 2500;

          recordMeasuredProfileLatency(
            target,
            candidate.name,
            measuredMs,
            probeStatus,
            group.presets,
            avoidGamePorts,
            safeCatalogPresets,
          );
          measurements.push({ name: candidate.name, status: probeStatus, ms: measuredMs });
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

        await stopWs().catch(() => undefined);
        await new Promise((r) => setTimeout(r, 300));

        if (wasRunning) {
          const fallbackName =
            winner?.name ||
            getBestProfileForTarget(
              target,
              group.presets,
              avoidGamePorts,
              safeCatalogPresets,
            );
          const finalNames = [...new Set([...otherNames, fallbackName].filter(Boolean))];
          if (finalNames.length > 0) {
            await startWs(finalNames, port, mode, avoidGamePorts).catch((e) => {
              setError(String((e as Error).message));
            });
          }
        } else if (winner && winner.status === "ok") {
          const finalNames = [...new Set([...otherNames, winner.name].filter(Boolean))];
          if (finalNames.length > 0) {
            await startWs(finalNames, port, mode, avoidGamePorts).catch((e) => {
              setError(String((e as Error).message));
            });
          }
        }

        setStatus(await fetchWsStatus().catch(() => status));
        setRankingVersion((v) => v + 1);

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
        setError(String((e as Error).message));
      } finally {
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
      enabledMap,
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
          `Сбой профиля «${result.failedProfile}» для ${target}. Автоматически переключено на 2-й лучший: «${result.nextBestProfile}» (задержка: ${result.latencyMs} мс).`,
        );
        if (status?.running) {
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
      if (privilege && privilege.needs_prompt && !privilege.granted) {
        setAwaitingGrant(true);
        const granted = await runGrant();
        setAwaitingGrant(false);
        if (!granted) return;
      }
      await startWs(names, port, mode, avoidGamePorts);
      setStatus(await fetchWsStatus());
    } catch (e) {
      const err = e as WsStartError;
      setError(String(err.message));
      if (err.tail) {
        const lines = err.tail
          .split("\n")
          .filter((line) => line.length > 0)
          .map((line) => `[dry-run] ${line}`);
        if (lines.length > 0) setLogLines((prev) => [...prev, ...lines].slice(-LOG_KEEP));
      }
      // Автоматический фолбэк при сбое старта: переключаем сбойный профиль на 2-й лучший из Топ-5
      for (const target of enabledTargets) {
        const group = specificGroups.find((g) => g.target === target);
        if (group && group.presets.length > 1) {
          const current = chosenFor(group);
          if (names.includes(current) && (err.message.includes(current) || names.length === 1)) {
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
                `Профиль «${failover.failedProfile}» дал сбой для ${target}. Автоматически переключено на 2-й лучший: «${failover.nextBestProfile}» (задержка: ${failover.latencyMs} мс). Нажмите «Включить» ещё раз.`,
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

  async function requestElevation(): Promise<boolean> {
    const bridge = elevationBridge();
    if (!bridge) {
      setError("Нет прав администратора: запустите ядро от имени администратора.");
      return false;
    }
    setElevating(true);
    setError("");
    try {
      const result = await bridge.request();
      if (result.ok && result.already) return true;
      if (!result.ok) setError(result.error ?? "Права не выданы — без них движок не запустится.");
      return false;
    } finally {
      setElevating(false);
    }
  }

  async function start() {
    if (status && !status.root && status.platform === "windows") {
      const ready = await requestElevation();
      if (!ready) return;
    }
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
      if (warpFallbackTargets.length > 0) {
        await stopWarpTunnel().catch(() => undefined);
      } else {
        const tunnelStatus = await fetchWarpTunnelStatus().catch(() => null);
        if (tunnelStatus?.running) {
          await stopWarpTunnel().catch(() => undefined);
        }
      }
      setWarpFallbackTargets([]);
      try {
        localStorage.removeItem("primebypass_warp_fallback");
      } catch (_) {}
      setStatus(await fetchWsStatus());
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setStopping(false);
    }
  }

  startRef.current = start;
  stopRef.current = stop;

  async function runAutoPick(options?: { autoStart?: boolean; forceFull?: boolean }) {
    if (autoRunningRef.current) {
      if (options?.autoStart) pendingAutoStartRef.current = true;
      if (options?.forceFull) pendingForceFullRef.current = true;
      return;
    }

    const isTargetExcluded = (target: string) =>
      (excludeGames && isGameTarget(target)) || effectiveExcludedTargetSet.has(target);

    const probeTargets = specificGroups.filter((group) => !isTargetExcluded(group.target));
    const forceFull = Boolean(options?.forceFull);
    const wasRunningInitially = Boolean(status?.running);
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
    try {
      if (forceFull && wasRunningInitially) {
        setAutoNote("Останавливаю текущий обход для полного переподбора конфигов и DNS…");
        await stopWs().catch(() => undefined);
        await new Promise((r) => setTimeout(r, 300));
        setStatus(await fetchWsStatus().catch(() => status));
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

        if (status && !status.root && status.platform === "windows") {
          const ready = await requestElevation();
          if (!ready) return;
        }
        if (privilege && privilege.needs_prompt && !privilege.granted) {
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

          if (r > 0 || Boolean(status?.running) || Object.keys(initialLocked).length > 0) {
            await stopWs().catch(() => undefined);
            await new Promise((rWait) => setTimeout(rWait, 250));
          }

          setAutoNote(
            `Шаг 2/3 (конфиг ${r + 1}/${maxRounds}): тестирую стратегии для ${stillFailing.join(", ")}…`,
          );

          let startedOk = false;
          try {
            await startWs(names, port, mode, avoidGamePorts);
            startedOk = true;
          } catch {
            for (const t of stillFailing) {
              const group = probeTargets.find((g) => g.target === t);
              const presetName = testedPreset[t];
              if (group && presetName) {
                recordMeasuredProfileLatency(
                  t,
                  presetName,
                  9999,
                  "failed",
                  group.presets,
                  avoidGamePorts,
                  safeCatalogPresets,
                );
              }
            }
          }

          if (!startedOk) continue;

          await new Promise((rWait) => setTimeout(rWait, 400));

          const failingDomains = stillFailing
            .map((t) => domainByTarget[t])
            .filter(Boolean);
          let roundResults: SiteCheckResult[] = [];
          try {
            await fetchCheckSites(failingDomains, { timeoutMs: 2000, attempts: 1 });
            let roundDone = false;
            for (let poll = 0; poll < 40 && !roundDone; poll += 1) {
              await new Promise((rWait) => setTimeout(rWait, 250));
              const checkStatus = await fetchCheckStatus();
              roundResults = checkStatus.results ?? [];
              roundDone = checkStatus.done;
            }
          } catch {
            roundResults = [];
          }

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
            const statusVal: "ok" | "slow" | "failed" = !check
              ? "failed"
              : check.status === "ok"
                ? "ok"
                : check.status === "slow"
                  ? "slow"
                  : "failed";
            const msVal =
              check && typeof check.ms === "number"
                ? check.ms
                : statusVal === "failed"
                  ? 9999
                  : 2500;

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
          await stopWs().catch(() => undefined);
          if (finalLockedNames.length > 0) {
            await new Promise((rWait) => setTimeout(rWait, 250));
            await startWs(finalLockedNames, port, mode, avoidGamePorts).catch((e) => {
              setError(String((e as Error).message));
            });
          }
        }

        if (finalLockedNames.length > 0) {
          await new Promise((rWait) => setTimeout(rWait, 400));
          const allVerifyDomains = targetsToTune.map((t) => domainByTarget[t]).filter(Boolean);
          let finalResults: SiteCheckResult[] = [];
          if (allVerifyDomains.length > 0) {
            try {
              setAutoNote("Проверяю итоговую совместимость выбранных DPI-конфигов…");
              await fetchCheckSites(allVerifyDomains, { timeoutMs: 2500, attempts: 1 });
              let fDone = false;
              for (let poll = 0; poll < 40 && !fDone; poll += 1) {
                await new Promise((rWait) => setTimeout(rWait, 250));
                const checkStatus = await fetchCheckStatus();
                finalResults = checkStatus.results ?? [];
                fDone = checkStatus.done;
              }
            } catch {
              finalResults = [];
            }
          }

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
              await stopWs().catch(() => undefined);
              if (survivingNames.length > 0) {
                await new Promise((rWait) => setTimeout(rWait, 250));
                await startWs(survivingNames, port, mode, avoidGamePorts).catch((e) => {
                  setError(String((e as Error).message));
                });
              }
              finalLockedNames = survivingNames;
            }
          }
        } else if (targetsToTune.every((t) => !lockedPreset[t])) {
          await stopWs().catch(() => undefined);
        }

        setStatus(await fetchWsStatus().catch(() => status));

        // Очищаем старые/ложные WARP-бейджи до проверки реального подключения WARP
        setWarpFallbackTargets(existingWarpTargets);
        try {
          if (existingWarpTargets.length > 0) {
            localStorage.setItem(
              "primebypass_warp_fallback",
              JSON.stringify(existingWarpTargets),
            );
          } else {
            localStorage.removeItem("primebypass_warp_fallback");
          }
        } catch (_) {}

        // Фаза 3: встроенный AmneziaWG WARP (sing-box-lx) в приоритете, fallback на warp-cli, никаких фейковых бейджей
        if (stillFailing.length === 0) {
          if (existingWarpTargets.length === 0) {
            await stopWarpTunnel().catch(() => undefined);
          }
          setAutoNote(
            `Авто-подбор завершён: разблокированы все ${allTargetNames.length} сервисов (${allTargetNames.join(", ")}). Чистый DNS и обход активны.`,
          );
        } else if (autoWarpFallback) {
          const combinedWarpTargets = [
            ...new Set([...existingWarpTargets, ...stillFailing]),
          ];
          const warpDomains = getWarpDomainsForTargets(combinedWarpTargets, customServices);

          setAutoNote(
            `Шаг 3/3: DPI не пробил ${stillFailing.join(", ")} — запускаю встроенный AmneziaWG WARP (трафик + DNS)…`,
          );

          await Promise.all(stillFailing.map((t) => syncHostsForTarget(t, false)));

          let amneziaTunnelOk = false;
          let warpErrorMsg = "";
          const excludedProcessNames = excludedApps.map((a) => a.name).filter(Boolean);
          try {
            const tunnelRes = await startWarpTunnel({
              mode: "split",
              domains: warpDomains,
              excluded_processes: excludedProcessNames,
              proxy_port: 40000,
            });
            if (tunnelRes.ok && tunnelRes.running) {
              amneziaTunnelOk = true;
            } else {
              warpErrorMsg =
                tunnelRes.error ||
                tunnelRes.last_error ||
                "встроенный раздельный AmneziaWG WARP не запустился";
            }
          } catch (e) {
            warpErrorMsg = String((e as Error).message || e);
          }

          const dpiUnlocked = targetsToTune.filter((t) => !stillFailing.includes(t));

          if (amneziaTunnelOk) {
            await new Promise((rWait) => setTimeout(rWait, 1400));
            const verifyDomains = stillFailing
              .map((t) => domainByTarget[t])
              .filter(Boolean);
            let verifiedWarpTargets: string[] = [];
            let warpStillDown: string[] = [...stillFailing];

            if (verifyDomains.length > 0) {
              try {
                await fetchCheckSites(verifyDomains, { timeoutMs: 4000, attempts: 2 });
                let vDone = false;
                let vResults: SiteCheckResult[] = [];
                for (let poll = 0; poll < 40 && !vDone; poll += 1) {
                  await new Promise((rWait) => setTimeout(rWait, 300));
                  const checkStatus = await fetchCheckStatus();
                  vResults = checkStatus.results ?? [];
                  vDone = checkStatus.done;
                }
                const okDomains = new Set(
                  vResults
                    .filter((i) => i.status === "ok")
                    .map((i) => i.domain.toLowerCase()),
                );
                verifiedWarpTargets = stillFailing.filter((t) =>
                  okDomains.has((domainByTarget[t] || "").toLowerCase()),
                );
                warpStillDown = stillFailing.filter(
                  (t) => !okDomains.has((domainByTarget[t] || "").toLowerCase()),
                );
              } catch {
                verifiedWarpTargets = [];
                warpStillDown = [...stillFailing];
              }
            }

            const finalWarpTargets = [
              ...new Set([...existingWarpTargets, ...verifiedWarpTargets]),
            ];
            setWarpFallbackTargets(finalWarpTargets);
            try {
              if (finalWarpTargets.length > 0) {
                localStorage.setItem(
                  "primebypass_warp_fallback",
                  JSON.stringify(finalWarpTargets),
                );
              } else {
                localStorage.removeItem("primebypass_warp_fallback");
              }
            } catch (_) {}

            if (verifiedWarpTargets.length > 0) {
              if (warpStillDown.length > 0) {
                // Перезапускаем split-туннель только на те сервисы, которые реально заработали через WARP (например, убираем rutracker.org, если он сам режет IP WARP)
                const narrowedTargets = [
                  ...new Set([...existingWarpTargets, ...verifiedWarpTargets]),
                ];
                const narrowedDomains = getWarpDomainsForTargets(narrowedTargets, customServices);
                await startWarpTunnel({
                  mode: "split",
                  domains: narrowedDomains,
                  excluded_processes: excludedProcessNames,
                  proxy_port: 40000,
                }).catch(() => undefined);
              }
              const warpDnsPatch: Record<string, TargetDnsState> = {};
              for (const t of verifiedWarpTargets) {
                const warpDns: TargetDnsState = {
                  providerId: "warp",
                  lastLatencyMs: 25,
                  lastTested: Date.now(),
                  status: "ok",
                };
                warpDnsPatch[t] = warpDns;
                saveTargetDns(t, warpDns);
              }
              setDnsMap((prev) => ({ ...prev, ...warpDnsPatch }));
            } else if (amneziaTunnelOk && existingWarpTargets.length === 0) {
              await stopWarpTunnel().catch(() => undefined);
            }

            const parts: string[] = [];
            if (dpiUnlocked.length > 0) parts.push(`DPI: ${dpiUnlocked.join(", ")}`);
            if (verifiedWarpTargets.length > 0) {
              parts.push(
                `Раздельный AmneziaWG WARP (только для этих сервисов): ${verifiedWarpTargets.join(", ")}`,
              );
            }
            if (warpStillDown.length > 0) {
              parts.push(`не удалось пробить: ${warpStillDown.join(", ")}`);
            }
            setAutoNote(`Авто-подбор завершён: ${parts.join(" · ")}.`);
          } else {
            setWarpFallbackTargets(existingWarpTargets);
            const reason = warpErrorMsg ? ` (${warpErrorMsg})` : "";
            setAutoNote(
              dpiUnlocked.length > 0
                ? `DPI разблокировал: ${dpiUnlocked.join(", ")}. Не удалось пробить через WARP: ${stillFailing.join(", ")}${reason}.`
                : `Ни DPI-конфиги, ни WARP не смогли подключиться для ${stillFailing.join(", ")}${reason}.`,
            );
          }
        } else {
          setWarpFallbackTargets(existingWarpTargets);
          const dpiUnlocked = targetsToTune.filter((t) => !stillFailing.includes(t));
          setAutoNote(
            dpiUnlocked.length > 0
              ? `DPI разблокировал: ${dpiUnlocked.join(", ")}. Непробиваемые сервисы (${stillFailing.join(", ")}) можно направить через WARP вручную.`
              : `DPI-конфиги не пробили ${stillFailing.join(", ")}. Включите авто-WARP или направьте сервис через WARP вручную.`,
          );
        }

        if (markFullTune) {
          setLastFullTuneTime(Date.now());
        }
      };

      setAutoNote("Шаг 1/3: проверяю доступность сервисов и подбираю чистый DNS…");
      await fetchCheckSites(
        probes.map((item) => item.domain),
        { timeoutMs: 2200, attempts: 1 },
      );
      let results: SiteCheckResult[] = [];
      let done = false;
      for (let attempt = 0; attempt < AUTO_PICK_POLLS && !done; attempt += 1) {
        await new Promise((resolve) => setTimeout(resolve, 300));
        const checkStatus = await fetchCheckStatus();
        results = checkStatus.results ?? [];
        setAutoProgress({ done: results.length, total: probes.length });
        done = checkStatus.done;
      }
      if (!done) {
        setError(`Проверка не завершилась за ${Math.round((AUTO_PICK_POLLS * 300) / 1000)} с`);
        return;
      }

      // Обновляем замеры задержки и рейтинги Топ-5 для проверяемых сервисов
      updateAllRankingsFromCheckResults(
        results,
        targetsToCheck.map((group) => group.target),
        presets,
        avoidGamePorts,
        safeCatalogPresets,
      );
      setRankingVersion((v) => v + 1);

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
      const hostsClearPromises: Promise<void>[] = [];
      for (const group of specificGroups) {
        if (isTargetExcluded(group.target)) {
          next[group.target] = false;
        } else {
          next[group.target] = picked.includes(group.target);
        }
        saveEnabled(group.target, next[group.target]);
        if (!next[group.target] && isEnabled(group.target, enabledMap)) {
          hostsClearPromises.push(syncHostsForTarget(group.target, false));
        }
      }
      setEnabledMap(next);

      const updatedDnsMap = { ...dnsMap };
      const dnsSyncPromises: Promise<void>[] = [...hostsClearPromises];
      await Promise.all(
        probes
          .filter((item) => next[item.target])
          .map(async (item) => {
            const match = findServiceMatch(item.target);
            const domains = match ? match.domains : [item.domain];
            try {
              const bench = await benchmarkAllDnsForDomains(domains);
              updatedDnsMap[item.target] = bench.state;
              saveTargetDns(item.target, bench.state);
              dnsSyncPromises.push(
                syncHostsForTarget(item.target, true, bench.state.lastResolvedIp),
              );
            } catch {
              // ignore
            }
          }),
      );
      setDnsMap(updatedDnsMap);
      await Promise.all(dnsSyncPromises);

      setLastCheckTime(Date.now());
      setNextCheckSeconds(checkIntervalMinutes * 60);

      const shouldAutoStart = Boolean(
        options?.autoStart || pendingAutoStartRef.current || forceFull || pendingForceFullRef.current,
      );
      pendingAutoStartRef.current = false;
      pendingForceFullRef.current = false;

      if (!shouldAutoStart) {
        setWarpFallbackTargets([]);
        try {
          localStorage.removeItem("primebypass_warp_fallback");
        } catch (_) {}
        setAutoNote(
          picked.length > 0
            ? `Авто-подбор завершён: найден чистый DNS и стартовый профиль для ${picked.length} заблокированных сервисов (${picked.join(", ")}). Нажмите «Включить» для перебора и запуска обхода.`
            : "Все проверяемые сервисы доступны напрямую без блокировки — обход не требуется.",
        );
        return;
      }

      if (picked.length === 0) {
        setWarpFallbackTargets([]);
        try {
          localStorage.removeItem("primebypass_warp_fallback");
        } catch (_) {}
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
      setError(String((e as Error).message));
    } finally {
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
    const interval = setInterval(() => {
      setNextCheckSeconds((prev) => {
        if (prev <= 1) {
          void runAutoPickRef.current();
          return checkIntervalMinutes * 60;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(interval);
  }, [profileMode, checkIntervalMinutes]);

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
  }, [chooseProfileMode]);

  useEffect(() => {
    if (presets.length === 0 || !status) return;
    let restart = false;
    let forceFullTune = false;
    try {
      if (localStorage.getItem("pp.restart_needed") === "1") {
        localStorage.removeItem("pp.restart_needed");
        restart = true;
      }
      if (localStorage.getItem("pp.force_full_tune") === "1") {
        localStorage.removeItem("pp.force_full_tune");
        forceFullTune = true;
      }
    } catch {
      // ignore
    }
    if (restart || forceFullTune) {
      setEnabledMap(loadEnabled());
      setRankingVersion((v) => v + 1);
      if (forceFullTune) {
        autoTriggeredRef.current = true;
        chooseProfileMode("auto");
        void runAutoPickRef.current({ autoStart: true, forceFull: true });
      } else {
        chooseProfileMode("profiles");
        if (status.running) {
          void stop().then(() => void start());
        } else {
          void start();
        }
      }
    }
  }, [presets.length, status, chooseProfileMode]);

  useEffect(() => {
    elevationBridge()
      ?.takeAutostart()
      .then((flag) => flag && setAutostart(true))
      .catch(() => undefined);
    settingsBridge()
      .get()
      .then((s) => {
        if (s.autoBypass) setAutostart(true);
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!autostart || presets.length === 0 || !status) return;
    setAutostart(false);
    if (!status.running) void start();
  });

  const running = status?.running ?? false;
  const busy = starting || stopping || granting || awaitingGrant || elevating;
  const needsPrompt = Boolean(privilege?.needs_prompt && !privilege?.granted);
  const platformKnown = Boolean(status);
  const isWindows = status ? status.platform === "windows" : true;
  const offline = !status && Boolean(pollError);
  const rightsGranted = Boolean(privilege?.granted || status?.root);
  const rightsKnown = Boolean(privilege || status);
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
    toggleWarpFallback,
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
    selectDns,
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
    error,
    pollError,
    logLines,
    dropped,
    clearLog,
  };
}

export type BypassModel = ReturnType<typeof useBypass>;
