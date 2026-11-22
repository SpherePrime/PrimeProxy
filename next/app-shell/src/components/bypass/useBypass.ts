import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  applyHosts,
  fetchCheckSites,
  fetchCheckStatus,
  fetchHostsFile,
  fetchPresets,
  fetchPrivilege,
  fetchWsLogs,
  fetchWsStatus,
  grantPrivilege,
  HostlistMode,
  PresetInfo,
  PrivilegeInfo,
  SiteCheckResult,
  startWs,
  stopWs,
  WsStartError,
  WsStatus,
} from "../../api";
import { SERVICES } from "../../data/hostsServices";
import {
  buildGroups,
  groupMatches,
  isEnabled,
  isUniversal,
  loadDefaults,
  loadEnabled,
  PresetGroup,
  ProfileMode,
  readProfileMode,
  saveEnabled,
  saveProfileMode,
  targetProbe,
} from "./presetCatalog";
import {
  getBestProfileForTarget,
  getTop5Profiles,
  ProfileScore,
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
import { elevationBridge, settingsBridge, warpBridge } from "../../electronBridge";

const AUTO_PICK_POLLS = 120;
const LOG_KEEP = 500;
const STATUS_POLL_MS = 2000;
const LOG_POLL_MS = 1500;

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
  const logTotalRef = useRef(0);

  const [customServices, setCustomServices] = useState<CustomService[]>(readCustomServices);
  const reloadCustomServices = useCallback(() => {
    setCustomServices(readCustomServices());
  }, []);

  const groups = useMemo(() => buildGroups(presets), [presets]);
  const universalGroups = groups.filter((g) => isUniversal(g.target));
  const specificGroups = useMemo(() => {
    const builtin = groups.filter((g) => !isUniversal(g.target));
    const fallbackPresets = builtin[0]?.presets || [];
    const customs: PresetGroup[] = customServices.map((c) => ({
      target: c.name,
      presets: fallbackPresets.slice(0, 5),
    }));
    return [...builtin, ...customs];
  }, [groups, customServices]);
  const hasUniversal = universalGroups.length > 0;
  const universalKnown = presets.length > 0;
  const effectiveMode: ProfileMode = profileMode;

  const [checkIntervalMinutes, setCheckIntervalMinutes] = useState(60);
  const [nextCheckSeconds, setNextCheckSeconds] = useState(60 * 60);
  const [lastCheckTime, setLastCheckTime] = useState<number | null>(null);
  const [autoBlockedCount, setAutoBlockedCount] = useState<number>(() => {
    return Object.values(enabledMap).filter(Boolean).length;
  });
  const [autoDirectCount, setAutoDirectCount] = useState<number>(() => {
    return Math.max(0, specificGroups.length - Object.values(enabledMap).filter(Boolean).length);
  });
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

  const chooseProfileMode = useCallback((next: ProfileMode) => {
    setProfileMode(next);
    saveProfileMode(next);
  }, []);

  useEffect(() => {
    settingsBridge()
      .get()
      .then((s) => {
        const mins = s.checkIntervalMinutes || 60;
        setCheckIntervalMinutes(mins);
        setNextCheckSeconds(mins * 60);
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    setAutoDirectCount(Math.max(0, specificGroups.length - Object.values(enabledMap).filter(Boolean).length));
  }, [specificGroups.length, enabledMap]);

  const visibleProfiles = specificGroups.filter((group) => groupMatches(group, search));
  const enabledTargets = specificGroups.filter((group) => isEnabled(group.target, enabledMap)).map((g) => g.target);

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

  const syncHostsForTarget = useCallback(
    async (target: string, enable: boolean, overrideIp?: string) => {
      try {
        const match = SERVICES.find(
          (s) =>
            s.title.toLowerCase() === target.toLowerCase() ||
            s.id.toLowerCase() === target.toLowerCase(),
        );
        if (!match) return;
        const fileData = await fetchHostsFile();
        const currentRows = fileData.managed_rows || [];

        let nextRows: [string, string][] = [];
        if (enable) {
          let ipToUse = overrideIp;
          if (!ipToUse) {
            const targetDns = dnsMap[target] || loadTargetDnsMap()[target];
            if (targetDns?.lastResolvedIp) {
              ipToUse = targetDns.lastResolvedIp;
            } else if (targetDns?.providerId !== "system") {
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

  const toggleGroup = useCallback(
    (target: string) => {
      setEnabledMap((prev) => {
        const next = !isEnabled(target, prev);
        saveEnabled(target, next);
        void syncHostsForTarget(target, next);
        return { ...prev, [target]: next };
      });
    },
    [syncHostsForTarget],
  );

  const setAllProfiles = useCallback(
    (value: boolean) => {
      const next: Record<string, boolean> = {};
      for (const group of specificGroups) {
        next[group.target] = value;
        saveEnabled(group.target, value);
        void syncHostsForTarget(group.target, value);
      }
      setEnabledMap((prev) => ({ ...prev, ...next }));
    },
    [specificGroups, syncHostsForTarget],
  );

  const selectDns = useCallback(
    async (target: string, providerId: DnsProviderId) => {
      const match = SERVICES.find(
        (s) =>
          s.title.toLowerCase() === target.toLowerCase() ||
          s.id.toLowerCase() === target.toLowerCase(),
      );
      const domains = match ? match.domains : [targetProbe(target)];
      const res = await resolveTargetDns(target, providerId, domains);
      setDnsMap((prev) => ({ ...prev, [target]: res }));
      if (isEnabled(target, enabledMap)) {
        await syncHostsForTarget(target, true, res.lastResolvedIp);
      }
    },
    [enabledMap, syncHostsForTarget],
  );

  const testDns = useCallback(
    async (target: string) => {
      setTestingDnsTarget(target);
      try {
        const match = SERVICES.find(
          (s) =>
            s.title.toLowerCase() === target.toLowerCase() ||
            s.id.toLowerCase() === target.toLowerCase(),
        );
        const current = dnsMap[target]?.providerId || "auto";
        const domains = match ? match.domains : [targetProbe(target)];
        const res = await resolveTargetDns(target, current, domains);
        setDnsMap((prev) => ({ ...prev, [target]: res }));
        if (isEnabled(target, enabledMap)) {
          await syncHostsForTarget(target, true, res.lastResolvedIp);
        }
      } finally {
        setTestingDnsTarget(null);
      }
    },
    [dnsMap, enabledMap, syncHostsForTarget],
  );

  const chosenFor = useCallback(
    (group: PresetGroup): string => {
      void rankingVersion;
      return getBestProfileForTarget(group.target, group.presets);
    },
    [rankingVersion],
  );

  const getTop5 = useCallback(
    (target: string, groupPresets: PresetInfo[]): ProfileScore[] => {
      void rankingVersion;
      return getTop5Profiles(target, groupPresets);
    },
    [rankingVersion],
  );

  const selectPreset = useCallback(
    (target: string, presetName: string) => {
      const group = groups.find((g) => g.target === target);
      if (!group) return;
      setActiveProfileInTop5(target, presetName, group.presets);
      setRankingVersion((v) => v + 1);
    },
    [groups],
  );

  const triggerFailover = useCallback(
    async (target: string) => {
      const group = groups.find((g) => g.target === target);
      if (!group || group.presets.length < 2) return;
      const currentActive = chosenFor(group);
      const result = reportProfileFailure(target, currentActive, group.presets);
      if (result) {
        setRankingVersion((v) => v + 1);
        setAutoNote(
          `Сбой профиля «${result.failedProfile}» для ${target}. Автоматически переключено на 2-й лучший: «${result.nextBestProfile}» (задержка: ${result.latencyMs} мс).`,
        );
        if (status?.running) {
          try {
            await stopWs();
            await new Promise((r) => setTimeout(r, 400));
            const activeGroups =
              effectiveMode === "all"
                ? universalGroups.slice(0, 1)
                : specificGroups.filter((g) => isEnabled(g.target, enabledMap));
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
    [groups, chosenFor, status?.running, effectiveMode, enabledTargets, specificGroups, universalGroups, enabledMap],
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
      await startWs(names, port, mode);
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
            const failover = reportProfileFailure(target, current, group.presets);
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
    const activeGroups = specificGroups.filter((group) => isEnabled(group.target, enabledMap));
    if (activeGroups.length === 0) {
      if (profileMode === "auto") {
        await runAutoPick();
        return;
      }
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
      setStatus(await fetchWsStatus());
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setStopping(false);
    }
  }

  async function runAutoPick() {
    const probes = specificGroups
      .map((group) => {
        const custom = customServices.find((c) => c.name.toLowerCase() === group.target.toLowerCase());
        const domain = custom && custom.domains[0] ? custom.domains[0] : targetProbe(group.target);
        return { target: group.target, domain };
      })
      .filter((item) => item.domain !== "");
    if (probes.length === 0) return;
    setAutoRunning(true);
    setError("");
    setAutoNote("");
    setAutoProgress({ done: 0, total: probes.length });
    try {
      await fetchCheckSites(probes.map((item) => item.domain));
      let results: SiteCheckResult[] = [];
      let done = false;
      for (let attempt = 0; attempt < AUTO_PICK_POLLS && !done; attempt += 1) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        const checkStatus = await fetchCheckStatus();
        results = checkStatus.results ?? [];
        setAutoProgress({ done: results.length, total: probes.length });
        done = checkStatus.done;
      }
      if (!done) {
        setError(`Проверка не завершилась за ${AUTO_PICK_POLLS} с`);
        return;
      }

      // Обновляем замеры задержки и рейтинги Топ-5 для каждого приложения
      updateAllRankingsFromCheckResults(
        results,
        specificGroups.map((group) => group.target),
        presets,
      );
      setRankingVersion((v) => v + 1);

      const blocked = new Set(results.filter((item) => item.status !== "ok").map((item) => item.domain));
      const picked = probes.filter((item) => blocked.has(item.domain)).map((item) => item.target);
      const next: Record<string, boolean> = {};
      for (const group of specificGroups) {
        next[group.target] = picked.includes(group.target);
        saveEnabled(group.target, next[group.target]);
      }
      setEnabledMap(next);
      // Параллельно подбираем лучший DNS (Cloudflare, Google, Quad9, AdGuard) для каждого сервиса
      const updatedDnsMap = { ...dnsMap };
      for (const item of probes) {
        const match = SERVICES.find(
          (s) =>
            s.title.toLowerCase() === item.target.toLowerCase() ||
            s.id.toLowerCase() === item.target.toLowerCase(),
        );
        const domains = match ? match.domains : [item.domain];
        try {
          const bench = await benchmarkAllDnsForDomains(domains);
          updatedDnsMap[item.target] = bench.state;
          saveTargetDns(item.target, bench.state);
          if (next[item.target]) {
            void syncHostsForTarget(item.target, true, bench.state.lastResolvedIp);
          }
        } catch {
          // ignore
        }
      }
      setDnsMap(updatedDnsMap);

      // Уровень 3: Резервный канал через WARP для намертво заблокированных сервисов
      const hardBlocked = probes
        .filter((p) => results.some((r) => r.domain === p.domain && r.status === "failed"))
        .map((p) => p.target);

      setWarpFallbackTargets(hardBlocked);
      try {
        localStorage.setItem("primebypass_warp_fallback", JSON.stringify(hardBlocked));
      } catch (_) {}

      if (hardBlocked.length > 0) {
        const warp = warpBridge();
        if (warp.connect) {
          warp.connect().catch(() => undefined);
        }
        if (warp.setSplitTunnel) {
          const fallbackDomains = probes
            .filter((p) => hardBlocked.includes(p.target))
            .map((p) => p.domain);
          warp.setSplitTunnel({
            enabled: true,
            domains: fallbackDomains,
            mode: "include",
          }).catch(() => undefined);
        }
      }

      setAutoBlockedCount(picked.length);
      setAutoDirectCount(Math.max(0, specificGroups.length - picked.length));
      setLastCheckTime(Date.now());
      setNextCheckSeconds(checkIntervalMinutes * 60);

      setAutoNote(
        picked.length > 0
          ? `Авто-подбор завершён: найден лучший профиль и DNS для ${picked.length} заблокированных сервисов (${picked.join(", ")})${hardBlocked.length > 0 ? `. Для ${hardBlocked.length} задействован резерв WARP (${hardBlocked.join(", ")})` : ""}.`
          : "Все сервисы доступны напрямую без блокировки — обход не требуется.",
      );

      // Если обход уже работал, сразу перезапускаем его с новым оптимизированным набором
      if (status?.running && picked.length > 0) {
        try {
          await stopWs();
          await new Promise((r) => setTimeout(r, 400));
          const activeGroups = specificGroups.filter((g) => next[g.target]);
          const names = [...new Set(activeGroups.map(chosenFor).filter(Boolean))];
          await startWithNames(names);
        } catch (e) {
          setError(String((e as Error).message));
        }
      }
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setAutoRunning(false);
    }
  }

  useEffect(() => {
    if (profileMode !== "auto") return;
    const interval = setInterval(() => {
      setNextCheckSeconds((prev) => {
        if (prev <= 1) {
          void runAutoPick();
          return checkIntervalMinutes * 60;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(interval);
  }, [profileMode, checkIntervalMinutes]);

  useEffect(() => {
    let restart = false;
    try {
      if (localStorage.getItem("pp.restart_needed") === "1") {
        localStorage.removeItem("pp.restart_needed");
        restart = true;
      }
    } catch {
      // ignore
    }
    if (restart && presets.length > 0 && status) {
      setEnabledMap(loadEnabled());
      chooseProfileMode("profiles");
      setRankingVersion((v) => v + 1);
      if (status.running) {
        void stop().then(() => void start());
      } else {
        void start();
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
    universalChosen,
    chosenFor,
    getTop5,
    selectPreset,
    triggerFailover,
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
    error,
    pollError,
    logLines,
    dropped,
    clearLog,
  };
}

export type BypassModel = ReturnType<typeof useBypass>;
