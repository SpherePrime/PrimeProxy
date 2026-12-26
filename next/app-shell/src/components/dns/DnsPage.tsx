import { useCallback, useEffect, useState } from "react";
import { DnsCurrent, fetchDnsCurrent } from "../../api";
import { Notice } from "../ui/Notice";
import { PageHead } from "../ui/PageHead";
import { Segmented } from "../ui/Segmented";
import { DnsChooser } from "./DnsChooser";
import { DnsProbe } from "./DnsProbe";
import { ServerCheck } from "./ServerCheck";
import "../../styles/pages/dns.css";

type DnsTab = "choose" | "check";

const FALLBACK_SERVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];

export function DnsPage() {
  const [tab, setTab] = useState<DnsTab>("choose");
  const [current, setCurrent] = useState<DnsCurrent | null>(null);

  const [loadError, setLoadError] = useState("");
  const load = useCallback(() => {
    setLoadError("");
    fetchDnsCurrent()
      .then(setCurrent)
      .catch((error) => {
        setCurrent(null);
        setLoadError(`Не удалось получить системные настройки DNS: ${error.message}`);
      });
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const system = current?.system.map((entry) => entry.server) ?? [];
  const servers = [...system, ...FALLBACK_SERVERS.filter((server) => !system.includes(server))];

  return (
    <div className="page">
      <PageHead
        eyebrow="Сеть"
        title={
          <>
            Серверы <em>DNS</em>
          </>
        }
        lead="Выберите сервер и нажмите «Применить», чтобы изменить DNS активного подключения."
        actions={
          <Segmented<DnsTab>
            label="Раздел DNS"
            value={tab}
            onChange={setTab}
            options={[
              { value: "choose", label: "Выбор" },
              { value: "check", label: "Проверка" },
            ]}
          />
        }
      />

      {loadError && <Notice tone="error" actions={<button className="btn btn--outline btn--sm" type="button" onClick={load}>Повторить</button>}>{loadError}</Notice>}
      {tab === "choose" && <DnsChooser current={current} onApplied={load} />}
      {tab === "check" && (
        <div className="stack">
          <DnsProbe servers={servers} />
          <ServerCheck />
        </div>
      )}
    </div>
  );
}
