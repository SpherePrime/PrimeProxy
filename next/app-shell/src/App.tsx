import { useEffect, useState } from "react";
import { fetchTgProxy, startTgProxy } from "./api";
import { BypassPage } from "./components/bypass/BypassPage";
import { CheckPage } from "./components/check/CheckPage";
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
import { elevationBridge, settingsBridge } from "./electronBridge";
import { useEngineStatus } from "./hooks/useEngineStatus";

export function App() {
  const [page, setPage] = useState<PageId>("bypass");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const engine = useEngineStatus();
  const [startRequested, setStartRequested] = useState(false);

  useEffect(() => elevationBridge()?.onStartBypass(() => {
    setPage("bypass");
    setStartRequested(true);
  }), []);

  useEffect(() => {
    let active = true;
    settingsBridge()
      .get()
      .then(async (settings) => {
        if (!active) return;
        if (settings.autoBypass) setStartRequested(true);
        if (settings.autoTelegram) {
          try {
            const status = await fetchTgProxy();
            if (active && !status.running) {
              await startTgProxy(status.host || "127.0.0.1", status.port || 1443, status.front || "");
            }
          } catch (e) {
            console.error("Auto-start Telegram proxy failed:", e);
          }
        }
      })
      .catch(() => undefined);
    return () => { active = false; };
  }, []);

  return (
    <div className="app">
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
          <BypassPage visible={page === "bypass"} startRequested={startRequested} onConsumed={() => setStartRequested(false)} />
          {page === "hosts" && <HostsPage />}
          {page === "cloudflare" && <CloudflarePage />}
          {page === "check" && <CheckPage onNavigate={setPage} />}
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
