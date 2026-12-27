import { useCallback, useEffect, useRef, useState } from "react";
import { useWindowVisible } from "../../hooks/useWindowVisible";
import { filesBridge } from "../../electronBridge";
import { fetchTgNetworks, fetchTgProxy, fetchTgWorker, saveTgSecret, startTgProxy, stopTgProxy, TgNetwork, TgProxyStatus, TgWorkerData } from "../../api";

export const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 1443;
const POLL_MS = 2000;
const LAN_PREFS = "primebypass_telegram_lan";

function readLanPrefs(): { share?: boolean; selectedIp?: string; phoneIp?: string } {
  try { return JSON.parse(localStorage.getItem(LAN_PREFS) || "null") ?? {}; }
  catch { return {}; }
}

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

export function phoneProxyLink(status: TgProxyStatus | null) {
  if (!status?.running || status.host !== "0.0.0.0" || !status.lan || !status.link.startsWith("tg://proxy?")) return "";
  const params = new URL(status.link).searchParams;
  params.set("server", status.lan.ip);
  return `https://t.me/proxy?${params}`;
}

export function useTgProxy() {
  const visible = useWindowVisible();
  const initialized = useRef(false);
  const [status, setStatus] = useState<TgProxyStatus | null>(null);
  const [host, setHost] = useState(DEFAULT_HOST);
  const [prefs] = useState(readLanPrefs);
  const [share, setShare] = useState(prefs.share === true);
  const [networks, setNetworks] = useState<TgNetwork[] | null>(null);
  const [networkError, setNetworkError] = useState("");
  const [selectedIp, setSelectedIp] = useState(prefs.selectedIp || "");
  const [phoneIp, setPhoneIp] = useState(prefs.phoneIp || "");
  const [port, setPort] = useState(String(DEFAULT_PORT));
  const [domain, setDomain] = useState("");
  const [busy, setBusy] = useState(false);
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [worker, setWorker] = useState<TgWorkerData | null>(null);

  const wasRunning = useRef(false);
  const revision = useRef(0);
  const [pollError, setPollError] = useState("");
  const load = useCallback(async () => {
    const id = ++revision.current;
    try {
      const data = await fetchTgProxy();
      if (id !== revision.current) return null;
      setPollError("");
      if (wasRunning.current && !data.running) {
        setNotice("");
        setError("");
      }
      wasRunning.current = data.running;
      setStatus(data);
      if (data.running) {
        setHost(data.lan ? DEFAULT_HOST : data.host);
        if (data.lan) {
          setShare(true);
          setPhoneIp(data.lan.phone_ip || "");
          setSelectedIp(data.lan.ip);
        }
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
    if (!visible) return;
    let alive = true;
    let timer: number;
    const tick = async () => {
      const data = await load();
      if (!alive) return;
      timer = window.setTimeout(tick, POLL_MS);
      if (!data || initialized.current) return;
      initialized.current = true;
      if (data.host && !data.running) setHost(data.host);
      if (data.port) setPort(String(data.port));
      setDomain(data.domain || "");
    };
    void tick();
    return () => {
      alive = false;
      revision.current++;
      window.clearTimeout(timer);
    };
  }, [load, visible]);

  const running = status?.running ?? false;
  const link = running ? status!.link : "";
  const address = `${host.trim() || DEFAULT_HOST}:${port || "—"}`;
  const lanIp = networks?.find(net => net.ip === selectedIp)?.ip || (networks?.length === 1 && !selectedIp ? networks[0].ip : "");
  const canStart = Boolean(status && (running || !share || lanIp));

  useEffect(() => {
    if (!share || running || !visible) return;
    let alive = true;
    let timer: number;
    const update = async () => {
      try {
        const list = await fetchTgNetworks();
        if (!alive) return;
        setNetworks(list);
        setNetworkError("");
      } catch (e) {
        if (!alive) return;
        setNetworks([]);
        setNetworkError((e as Error).message);
      }
      timer = window.setTimeout(update, 4000);
    };
    void update();
    return () => {
      alive = false;
      window.clearTimeout(timer);
      setNetworks(null);
    };
  }, [share, running, visible]);

  useEffect(() => {
    try { localStorage.setItem(LAN_PREFS, JSON.stringify({ share, selectedIp, phoneIp })); }
    catch (error) { setError(`Не удалось сохранить настройки телефона: ${(error as Error).message}`); }
  }, [share, selectedIp, phoneIp]);

  function toggleShare() {
    setShare(!share);
    setNetworkError("");
    setError("");
    setNotice("");
    setHost(DEFAULT_HOST);
  }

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
    if (busy || opening || !status || !canStart) return;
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
    if (share && phoneIp.trim()) {
      const parts = phoneIp.trim().split(".");
      const [a, b] = parts.map(Number);
      if (phoneIp.trim() === lanIp || parts.length !== 4 || parts.some(p => !/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255) ||
          !(a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168))) {
        setError("Укажите локальный IPv4 телефона из настроек Wi-Fi или оставьте поле пустым.");
        return;
      }
    }
    setBusy(true);
    setError("");
    let link: string;
    try {
      const proxy = await startTgProxy(share ? "0.0.0.0" : host.trim() || DEFAULT_HOST, value, domain.trim(), share ? lanIp : undefined, phoneIp.trim() || undefined);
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

  async function changeSecret(secret?: string) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await saveTgSecret(secret);
      await load();
      setNotice("Секрет обновлён. После запуска добавьте прокси заново по свежему QR-коду или ссылке.");
      return true;
    } catch (error) {
      setError((error as Error).message);
      return false;
    } finally { setBusy(false); }
  }

  async function disconnect() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await stopTgProxy();
      await load();
      if (result.firewall_error) setError(`Прокси остановлен, но правило Windows не удалено: ${result.firewall_error}`);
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
    share,
    toggleShare,
    canStart,
    networks,
    networkError,
    lanIp,
    setSelectedIp,
    phoneIp,
    setPhoneIp,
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
    changeSecret,
    copy,
    loadWorker,
  };
}

export type TgModel = ReturnType<typeof useTgProxy>;
