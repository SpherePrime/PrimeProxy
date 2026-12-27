import { useEffect, useRef, useState } from "react";
import { fetchTgProxy, startTgProxy } from "./api";
import { BypassPage } from "./components/bypass/BypassPage";
import { useBypass } from "./components/bypass/useBypass";
import { CheckPage } from "./components/check/CheckPage";
import { toggleSavedWarp } from "./components/cloudflare/useCloudflareWarp";
import { Notice } from "./components/ui/Notice";
import { CloudflarePage } from "./components/cloudflare/CloudflarePage";
import { DnsPage } from "./components/dns/DnsPage";
import { HostsPage } from "./components/hosts/HostsPage";
import { LogsPage } from "./components/logs/LogsPage";
import { SettingsModal } from "./components/settings/SettingsModal";
import { Backdrop } from "./components/shell/Backdrop";
import { NavTabs } from "./components/shell/NavTabs";
import { PageId } from "./components/shell/pages";
import { TopBar } from "./components/shell/TopBar";
import { TelegramPage } from "./components/telegram/TelegramPage";
import { elevationBridge, requestAdmin, settingsBridge } from "./electronBridge";
import { useEngineStatus } from "./hooks/useEngineStatus";
import { useWindowVisible } from "./hooks/useWindowVisible";

export function App() {
  const [page, setPage] = useState<PageId>("bypass");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const visible = useWindowVisible();
  const [startRequested, setStartRequested] = useState(false);
  const [startupErrors, setStartupErrors] = useState<string[]>([]);
  const bypass = useBypass(startRequested, () => setStartRequested(false), visible && page === "bypass");
  const engine = useEngineStatus(bypass.status, visible);
  const warpPending = useRef(false);

  const [requesting, setRequesting] = useState(false);
  async function elevate() {
    setRequesting(true);
    try {
      await requestAdmin();
    } catch (error) {
      reportFailure("Права администратора", error);
    } finally {
      setRequesting(false);
    }
  }

  function reportFailure(service: string, error: unknown) {
    const message = `${service}: ${error instanceof Error ? error.message : String(error)}`;
    setStartupErrors((previous) => [...new Set([...previous, message])]);
    elevationBridge()?.showFailure();
  }

  async function handleWarp(autostart: boolean) {
    if (warpPending.current) return;
    warpPending.current = true;
    try {
      await toggleSavedWarp(autostart);
    } catch (error) {
      reportFailure("Cloudflare WARP", error);
    } finally {
      warpPending.current = false;
      elevationBridge()?.refreshTray();
    }
  }

  useEffect(() => elevationBridge()?.onToggleWarp(() => void handleWarp(false)), []);
  useEffect(() => {
    document.getElementById("main")?.scrollTo(0, 0);
  }, [page]);

  useEffect(() => elevationBridge()?.onStartBypass(() => {
    setPage("bypass");
    setStartRequested(true);
  }), []);

  useEffect(() => {
    if (settingsBridge().backgroundStarted) return;
    let active = true;
    settingsBridge()
      .get()
      .then(async (settings) => {
        if (!active) return;
        if (!elevationBridge()?.restricted) {
          if (settings.autoBypass) setStartRequested(true);
          if (settings.autoWarp) void handleWarp(true);
        }
        if (settings.autoTelegram) {
          try {
            const status = await fetchTgProxy();
            if (active && !status.running) {
              const host = status.host || "127.0.0.1";
              if (host !== "127.0.0.1" && host !== "::1") throw new Error("Автозапуск доступен только на локальном адресе.");
              await startTgProxy(host, status.port || 1443, status.domain || "");
            }
          } catch (e) {
            if (active) reportFailure("Автозапуск прокси Telegram", e);
          }
        }
      })
      .catch((error) => { if (active) reportFailure("Загрузка настроек", error); });
    return () => { active = false; };
  }, []);

  return (
    <div className={`app${visible ? "" : " is-hidden"}`}>
      <a className="skip-link" href="#main">
        К содержимому
      </a>
      <Backdrop />
      <TopBar
        current={page}
        engine={engine}
        onNavigate={setPage}
        onOpenSettings={() => setSettingsOpen(true)}
      />
      <div className="app__body">
        <main className="content" id="main" tabIndex={-1}>
          {(startupErrors.length > 0 || elevationBridge()?.restricted) && (
            <div className="startup-errors">
              {elevationBridge()?.restricted && (
                <Notice tone="warn" actions={
                  <button type="button" className="btn btn--ghost btn--sm" disabled={requesting} onClick={elevate}>
                    {requesting ? "Жду подтверждения…" : "Запросить права"}
                  </button>
                }>Ограниченный режим. Для обхода, системного DNS и записи в hosts нужны права администратора.</Notice>
              )}
            {startupErrors.map((message) => (
                <Notice key={message} tone="error" actions={
                  <button type="button" className="btn btn--ghost btn--sm" onClick={() => setStartupErrors((list) => list.filter((item) => item !== message))}>Закрыть</button>
                }>{message}</Notice>
              ))}
            </div>
          )}
          {page === "bypass" && <BypassPage model={bypass} />}
          {page === "hosts" && <HostsPage />}
          {page === "cloudflare" && <CloudflarePage />}
          {page === "check" && <CheckPage bypass={bypass} onNavigate={setPage} />}
          {page === "logs" && <LogsPage />}
          {page === "dns" && <DnsPage />}
          {page === "telegram" && <TelegramPage />}
        </main>
        <NavTabs current={page} onNavigate={setPage} variant="bottom" />
      </div>
      <SettingsModal isOpen={settingsOpen} onClose={() => setSettingsOpen(false)} />
    </div>
  );
}
