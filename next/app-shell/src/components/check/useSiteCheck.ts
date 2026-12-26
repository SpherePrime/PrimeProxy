import { useEffect, useMemo, useState } from "react";
import { fetchCheckSites, fetchCheckStatus, SiteCheckResult } from "../../api";
import { ALL_DOMAINS, CheckGroup } from "../../data/checkDomains";
import { readCustomServices } from "../bypass/customServices";

const MAX_POLLS = 120;

export function useSiteCheck() {
  const customDomains = useMemo(
    () => readCustomServices().flatMap((s) => s.domains),
    [],
  );
  const allAvailableDomains = useMemo(
    () => Array.from(new Set([...ALL_DOMAINS, ...customDomains])),
    [customDomains],
  );

  const [checked, setChecked] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(
      Array.from(new Set([...ALL_DOMAINS, ...readCustomServices().flatMap((s) => s.domains)])).map(
        (domain) => [domain, true],
      ),
    ),
  );
  const [job, setJob] = useState<number | null>(null);
  const [starting, setStarting] = useState(false);
  const running = starting || job !== null;
  const [finished, setFinished] = useState(false);
  const [results, setResults] = useState<SiteCheckResult[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState("");

  useEffect(() => {
    if (job === null) return;
    let timer: number;
    let alive = true;
    let attempts = 0;
    const tick = async () => {
      attempts += 1;
      try {
        const status = await fetchCheckStatus();
        if (!alive) return;
        if (status.started_at !== job) throw new Error("Уже начата другая проверка сайтов.");
        setResults(status.results ?? []);
        if (status.done) {
          setFinished(true);
          setJob(null);
          return;
        }
        if (attempts >= MAX_POLLS) {
          setError(`Проверка не завершилась за ${MAX_POLLS} с`);
          setJob(null);
          return;
        }
        timer = window.setTimeout(tick, 1000);
      } catch (e) {
        if (!alive) return;
        setError(String((e as Error).message));
        setJob(null);
      }
    };
    void tick();
    return () => {
      alive = false;
      window.clearTimeout(timer);
    };
  }, [job]);

  const toggle = (domain: string) => setChecked((prev) => ({ ...prev, [domain]: !prev[domain] }));

  const toggleGroup = (group: CheckGroup) => {
    const domains = group.services.map((service) => service.domain);
    const allOn = domains.every((domain) => checked[domain]);
    setChecked((prev) => {
      const next = { ...prev };
      for (const domain of domains) next[domain] = !allOn;
      return next;
    });
  };

  const selectedCount = allAvailableDomains.filter((domain) => checked[domain]).length;
  const allSelected = selectedCount === allAvailableDomains.length;

  const toggleAll = () =>
    setChecked(Object.fromEntries(allAvailableDomains.map((domain) => [domain, !allSelected])));

  async function run() {
    const domains = allAvailableDomains.filter((domain) => checked[domain]);
    if (domains.length === 0) {
      setError("Отметьте хотя бы один домен");
      return;
    }
    setError("");
    setResults([]);
    setFinished(false);
    setTotal(domains.length);
    setStarting(true);
    try {
      const started = await fetchCheckSites(domains);
      setJob(started.started_at);
      setTotal(started.count);
    } catch (e) {
      setError(String((e as Error).message));
    } finally {
      setStarting(false);
    }
  }

  const okCount = results.filter((r) => r.status === "ok").length;
  const blocked = results.filter((r) => r.status === "blocked");
  const slowCount = results.filter((r) => r.status === "slow").length;

  return {
    checked,
    toggle,
    toggleGroup,
    toggleAll,
    allSelected,
    selectedCount,
    running,
    finished,
    results,
    total,
    error,
    run,
    okCount,
    blocked,
    slowCount,
  };
}

export type SiteCheckModel = ReturnType<typeof useSiteCheck>;
