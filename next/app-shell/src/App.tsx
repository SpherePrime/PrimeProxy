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
import { settingsBridge } from "./electronBridge";
import { useEngineStatus } from "./hooks/useEngineStatus";

export function App() {
  const [page, setPage] = useState<PageId>("bypass");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const engine = useEngineStatus();

  useEffect(() => {
    settingsBridge()
      .get()
      .then(async (settings) => {
        if (settings.autoTelegram) {
          try {
            const status = await fetchTgProxy();
            if (!status.running) {
              await startTgProxy(status.host || "127.0.0.1", status.port || 1080, status.front || "");
            }
          } catch (e) {
            console.error("Auto-start Telegram proxy failed:", e);
          }
        }
      })
      .catch(() => undefined);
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
          <div style={{ display: page === "bypass" || page === "hosts" ? "contents" : "none" }}>
            <BypassPage />
          </div>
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
