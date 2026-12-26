import { useMemo, useState } from "react";
import { targetForDomain } from "../bypass/presetCatalog";
import type { PageId } from "../shell/pages";
import { Notice } from "../ui/Notice";
import { PageHead } from "../ui/PageHead";
import { Segmented } from "../ui/Segmented";
import { DeepDiagnosticPanel } from "./DeepDiagnosticPanel";
import { DomainPicker } from "./DomainPicker";
import { ResultsPanel } from "./ResultsPanel";
import { useSiteCheck } from "./useSiteCheck";
import "../../styles/pages/check.css";

type CheckTab = "sites" | "deep" | "network";

const CHECK_TABS = [
  { value: "sites" as const, label: "Доступность сервисов" },
  { value: "deep" as const, label: "Глубокая проверка CDN" },
  { value: "network" as const, label: "Буферблоат и игры" },
];

export function CheckPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const model = useSiteCheck();
  const [tab, setTab] = useState<CheckTab>("sites");

  const fixTargets = useMemo(() => {
    const targets = model.blocked
      .map(({ domain }) => model.customServices.find((s) => s.domains.includes(domain))?.name ?? targetForDomain(domain))
      .filter((target): target is string => Boolean(target));
    return [...new Set(targets)];
  }, [model.blocked, model.customServices]);

  const enableProfiles = () => {
    window.dispatchEvent(new CustomEvent("pp:select-blocked", { detail: fixTargets }));
    onNavigate("bypass");
  };

  return (
    <div className="page">
      <PageHead
        eyebrow="Диагностика"
        title={
          <>
            Что <em>заблокировано</em>
          </>
        }
        lead="Прямая проверка доступности сервисов, CDN-поддоменов, буферблоата и игрового пинга из вашей сети."
      />

      <div className="check-tabs">
        <Segmented value={tab} options={CHECK_TABS} onChange={setTab} label="Режимы диагностики" />
      </div>

      {tab === "sites" ? (
        <>
          <div className="notices">{model.error && <Notice tone="error">{model.error}</Notice>}</div>

          <div className="layout">
            <div className="layout__main">
              <DomainPicker model={model} />
            </div>
            <aside className="layout__side layout__side--sticky">
              <ResultsPanel model={model} fixableCount={fixTargets.length} onFix={enableProfiles} />
            </aside>
          </div>
        </>
      ) : tab === "deep" ? (
        <DeepDiagnosticPanel mode="deep" />
      ) : (
        <DeepDiagnosticPanel mode="network" />
      )}
    </div>
  );
}
