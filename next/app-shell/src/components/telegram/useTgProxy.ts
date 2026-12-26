import { useCallback, useEffect, useRef, useState } from "react";
import { fetchTgProxy, fetchTgWorker, startTgProxy, stopTgProxy, TgProxyStatus, TgWorkerData } from "../../api";

export const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 1443;
const POLL_MS = 2000;

export function bytesLabel(value: number): string {
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} МБ`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} КБ`;
  return `${value} Б`;
}

export function useTgProxy() {
  const [status, setStatus] = useState<TgProxyStatus | null>(null);
  const [host, setHost] = useState(DEFAULT_HOST);
  const [port, setPort] = useState(String(DEFAULT_PORT));
  const [domain, setDomain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [worker, setWorker] = useState<TgWorkerData | null>(null);

  const revision = useRef(0);
  const [pollError, setPollError] = useState("");
  const load = useCallback(async () => {
    const id = ++revision.current;
    try {
      const data = await fetchTgProxy();
      if (id !== revision.current) return null;
      setPollError("");
      setStatus(data);
      return data;
    } catch (e) {
      if (id === revision.current) setPollError(String(e instanceof Error ? e.message : e));
      return null;
    }
  }, []);

  useEffect(() => {
    let alive = true;
    let timer: number;
    let initialized = false;
    const tick = async () => {
      const data = await load();
      if (!alive) return;
      timer = window.setTimeout(tick, POLL_MS);
      if (!data || initialized) return;
      initialized = true;
      if (data.host) setHost(data.host);
      if (data.port) setPort(String(data.port));
      if (data.front && data.front.includes(".")) setDomain(data.front);
    };
    void tick();
    return () => {
      alive = false;
      revision.current++;
      window.clearTimeout(timer);
    };
  }, [load]);

  const running = status?.running ?? false;
  const link = status?.link ?? "";

  async function connect() {
    const value = Number(port);
    if (!/^\d+$/.test(port.trim()) || !Number.isInteger(value) || value <= 0 || value > 65535) {
      setError("Порт должен быть числом от 1 до 65535");
      return;
    }
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await startTgProxy(host.trim() || DEFAULT_HOST, value, domain.trim());
      setNotice("Прокси поднят — добавьте ссылку в Telegram.");
      await load();
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    } finally {
      setBusy(false);
    }
  }

  async function disconnect() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await stopTgProxy();
      setNotice("Прокси остановлен.");
      await load();
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    } finally {
      setBusy(false);
    }
  }

  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text);
      setNotice(`${what} скопирован в буфер обмена.`);
      setError("");
    } catch (e) {
      setError(`Не удалось скопировать: ${String((e as Error).message)}`);
    }
  }

  async function loadWorker() {
    setError("");
    try {
      setWorker(await fetchTgWorker());
      setNotice("Код воркера готов — скопируйте его в Cloudflare.");
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    }
  }

  return {
    status,
    running,
    link,
    host,
    setHost,
    port,
    setPort,
    domain,
    setDomain,
    busy,
    error: error || pollError,
    notice,
    worker,
    connect,
    disconnect,
    copy,
    loadWorker,
  };
}

export type TgModel = ReturnType<typeof useTgProxy>;
