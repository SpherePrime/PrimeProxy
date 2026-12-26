import { useCallback, useEffect, useRef, useState } from "react";
import { filesBridge } from "../../electronBridge";
import { fetchTgProxy, fetchTgWorker, startTgProxy, stopTgProxy, TgProxyStatus, TgWorkerData } from "../../api";

export const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 1443;
const POLL_MS = 2000;

export function bytesLabel(value: number): string {
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} МБ`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} КБ`;
  return `${value} Б`;
}

export async function openProxyLink(link: string) {
  if (!link?.startsWith("tg://proxy?")) throw new Error("Ядро не вернуло ссылку MTProto.");
  const files = filesBridge();
  if (files) {
    const result = await files.open(link);
    if (!result.ok) throw new Error(result.error || "Проверьте установку Telegram.");
  } else {
    window.location.assign(link);
  }
}

export function useTgProxy() {
  const [status, setStatus] = useState<TgProxyStatus | null>(null);
  const [host, setHost] = useState(DEFAULT_HOST);
  const [port, setPort] = useState(String(DEFAULT_PORT));
  const [domain, setDomain] = useState("");
  const [busy, setBusy] = useState(false);
  const [opening, setOpening] = useState(false);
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
      if (data.running) {
        setHost(data.host);
        setPort(String(data.port));
        setDomain(data.domain || "");
      }
      return data;
    } catch (e) {
      if (id === revision.current) {
        setStatus(null);
        setNotice("");
        setPollError(e instanceof TypeError ? "Нет связи с ядром. Повторяю запрос…" : `Не удалось получить состояние прокси: ${(e as Error).message}`);
      }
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
      setDomain(data.domain || "");
    };
    void tick();
    return () => {
      alive = false;
      revision.current++;
      window.clearTimeout(timer);
    };
  }, [load]);

  const running = status?.running ?? false;
  const link = running ? status!.link : "";
  const address = running ? `${status!.host}:${status!.port}` : `${host.trim() || DEFAULT_HOST}:${port || "—"}`;

  async function openTelegram(url: string) {
    setOpening(true);
    setError("");
    setNotice("");
    try {
      await openProxyLink(url);
      setNotice("Подтвердите добавление прокси в Telegram.");
    } catch (error) {
      setError(`Не удалось открыть Telegram. Скопируйте ссылку вручную. ${(error as Error).message}`);
    } finally {
      setOpening(false);
    }
  }

  async function connect(open = false) {
    if (busy || opening || !status) return;
    if (running) {
      if (open) await openTelegram(status.link);
      return;
    }
    setNotice("");
    const value = Number(port);
    if (!/^\d+$/.test(port.trim()) || !Number.isInteger(value) || value <= 0 || value > 65535) {
      setError("Порт должен быть числом от 1 до 65535");
      return;
    }
    setBusy(true);
    setError("");
    let link: string;
    try {
      const proxy = await startTgProxy(host.trim() || DEFAULT_HOST, value, domain.trim());
      link = proxy.link;
      await load();
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
      return;
    } finally {
      setBusy(false);
    }
    if (open) await openTelegram(link);
  }

  async function disconnect() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await stopTgProxy();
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
      setNotice(`Скопировано в буфер обмена: ${what.toLowerCase()}.`);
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
    opening,
    pollError,
    address,
    error: pollError || error,
    notice: error || pollError ? "" : notice,
    worker,
    connect,
    disconnect,
    copy,
    loadWorker,
  };
}

export type TgModel = ReturnType<typeof useTgProxy>;
