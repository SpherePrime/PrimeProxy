import { useEffect, useMemo, useRef, useState } from "react";
import { probeSites, SiteCheckResult } from "../../api";
import { ALL_DOMAINS, CheckGroup } from "../../data/checkDomains";
import { readCustomServices } from "../bypass/customServices";

export function useSiteCheck() {
  const [customServices, setCustomServices] = useState(readCustomServices);
  const customDomains = useMemo(() => customServices.flatMap((s) => s.domains), [customServices]);
  const allAvailableDomains = useMemo(
    () => Array.from(new Set([...ALL_DOMAINS, ...customDomains])),
    [customDomains],
  );

  const [checked, setChecked] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(allAvailableDomains.map((domain) => [domain, true])),
  );
  useEffect(() => {
    const reload = () => {
      const sites = readCustomServices();
      setCustomServices(sites);
      setChecked((prev) => ({ ...Object.fromEntries(sites.flatMap((s) => s.domains.map((d) => [d, true]))), ...prev }));
    };
    window.addEventListener("pp:sites-changed", reload);
    return () => window.removeEventListener("pp:sites-changed", reload);
  }, []);
  const [running, setRunning] = useState(false);
  const controller = useRef<AbortController>();
  const [finished, setFinished] = useState(false);
  const [results, setResults] = useState<SiteCheckResult[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState("");

  useEffect(() => () => controller.current?.abort(), []);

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

  const selectedDomains = allAvailableDomains.filter((domain) => checked[domain]);
  const selectedCount = selectedDomains.length;
  const allSelected = selectedCount === allAvailableDomains.length;

  const toggleAll = () =>
    setChecked(Object.fromEntries(allAvailableDomains.map((domain) => [domain, !allSelected])));

  async function run() {
    const domains = selectedDomains;
    if (domains.length === 0) {
      setError("Отметьте хотя бы один домен");
      return;
    }
    setError("");
    setResults([]);
    setFinished(false);
    setTotal(domains.length);
    const current = new AbortController();
    controller.current = current;
    setRunning(true);
    try {
      await probeSites(domains, {}, setResults, current.signal);
      setFinished(true);
    } catch (e) {
      if (!current.signal.aborted) setError((e as Error).message);
    } finally {
      setRunning(false);
    }
  }

  const okCount = results.filter((r) => r.status === "ok").length;
  const blocked = results.filter((r) => r.status === "blocked");
  const slowCount = results.filter((r) => r.status === "slow").length;

  return {
    customServices,
    checked,
    toggle,
    toggleGroup,
    toggleAll,
    allSelected,
    selectedCount,
    selectedDomains,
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
