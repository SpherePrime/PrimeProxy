import { useCallback, useEffect, useMemo, useState } from "react";
import { requestAdmin } from "../../electronBridge";
import { HostsPermissionError, updateHosts, fetchHostsFile, HostsApplyResponse, HostsFileResponse } from "../../api";
import { resolveHostsRows } from "../bypass/targetDns";
import { CATEGORIES, countIn, Service, SERVICES } from "../../data/hostsServices";

const catalog = new Set(SERVICES.flatMap((service) => service.domains));
function selectedDomains(file: HostsFileResponse | null) {
  return new Set((file?.managed_rows ?? []).map(([name]) => name.toLowerCase()).filter((name) => catalog.has(name)));
}

export function useHosts() {
  const [file, setFile] = useState<HostsFileResponse | null>(null);
  const [desired, setDesired] = useState<Set<string>>(new Set());
  const [loaded, setLoaded] = useState(false);
  const [search, setSearch] = useState("");
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [applied, setApplied] = useState<HostsApplyResponse | null>(null);

  const load = useCallback(async () => {
    setLoaded(false);
    setConfirmOpen(false);
    try {
      const data = await fetchHostsFile();
      setFile(data);
      setDesired(selectedDomains(data));
      setLoaded(!data.error && data.content !== null);
      setError(null);
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const current = useMemo(() => selectedDomains(file), [file]);
  const added = useMemo(() => [...desired].filter((domain) => !current.has(domain)), [desired, current]);
  const removed = useMemo(() => [...current].filter((domain) => !desired.has(domain)), [desired, current]);
  const repairs = useMemo(() => [...new Set((file?.managed_rows ?? [])
    .filter(([name, ip]) => ip === "127.0.0.2" && desired.has(name.toLowerCase()))
    .map(([name]) => name.toLowerCase()))], [file, desired]);
  const dirty = added.length > 0 || removed.length > 0 || repairs.length > 0;

  const unlockedCount = SERVICES.filter((service) => countIn(current, service.domains) === service.domains.length).length;
  const partialCount = SERVICES.filter((service) => {
    const count = countIn(current, service.domains);
    return count > 0 && count < service.domains.length;
  }).length;
  const selectedCount = SERVICES.filter((service) => countIn(desired, service.domains) > 0).length;

  const query = search.trim().toLowerCase();
  const visibleCategories = useMemo(
    () =>
      CATEGORIES.map((category) => ({
        ...category,
        services: category.services.filter(
          (service) =>
            query === "" ||
            service.title.toLowerCase().includes(query) ||
            service.note.toLowerCase().includes(query) ||
            service.domains.some((domain) => domain.includes(query)),
        ),
      })).filter((category) => category.services.length > 0),
    [query],
  );

  const toggleService = (service: Service) => {
    setDesired((prev) => {
      const next = new Set(prev);
      const allIn = service.domains.every((domain) => next.has(domain));
      for (const domain of service.domains) {
        if (allIn) next.delete(domain);
        else next.add(domain);
      }
      return next;
    });
    setNotice(null);
    setConfirmOpen(false);
  };

  const fillAll = () => {
    setDesired(new Set(catalog));
    setNotice(null);
    setConfirmOpen(false);
  };

  const clearAll = () => {
    setDesired(new Set());
    setNotice(null);
    setConfirmOpen(false);
  };

  const reset = () => {
    void load();
    setConfirmOpen(false);
  };

  const apply = async () => {
    if (!loaded || busy || !dirty) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await updateHosts(async () => {
        const requested = [...added, ...repairs];
        const rows = await resolveHostsRows(requested);
        const missing = requested.filter((name) => !rows.has(name));
        if (missing.length) {
          throw new Error(`Не удалось получить IP для ${missing.slice(0, 3).join(", ")}. Изменения не записаны.`);
        }
        for (const name of removed) rows.set(name, null);
        return rows;
      });
      setApplied(result);
      setConfirmOpen(false);
      setNotice(result ? "Изменения записаны в hosts." : "Изменения уже применены.");
      await load();
    } catch (e) {
      setConfirmOpen(false);
      if (e instanceof HostsPermissionError) {
        try {
          if (await requestAdmin()) setError(e.message);
          else setNotice("После перезапуска повторите запись в hosts.");
        } catch (error) {
          setError((error as Error).message);
        }
      } else {
        setError(String(e instanceof Error ? e.message : e));
      }
    } finally {
      setBusy(false);
    }
  };

  return {
    file,
    desired,
    current,
    loaded,
    search,
    setSearch,
    confirmOpen,
    setConfirmOpen,
    busy,
    error,
    notice,
    applied,
    added,
    repairs,
    removed,
    dirty,
    unlockedCount,
    partialCount,
    selectedCount,
    visibleCategories,
    toggleService,
    fillAll,
    clearAll,
    reset,
    reload: load,
    apply,
  };
}

export type HostsModel = ReturnType<typeof useHosts>;
