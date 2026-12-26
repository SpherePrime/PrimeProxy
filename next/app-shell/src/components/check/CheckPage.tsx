import { useEffect, useMemo, useState } from "react";
import type { BypassModel } from "../bypass/useBypass";
import { StrategyPanel } from "./StrategyPanel";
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

type CheckTab = "sites" | "strategies" | "deep" | "network";

const CHECK_TABS = [
  { value: "sites" as const, label: "Доступность" },
  { value: "strategies" as const, label: "Подбор стратегий" },
  { value: "deep" as const, label: "CDN" },
  { value: "network" as const, label: "Сеть и игры" },
];

export function CheckPage({ onNavigate, bypass }: { onNavigate: (page: PageId) => void; bypass: BypassModel }) {
  const model = useSiteCheck();
  const [tab, setTab] = useState<CheckTab>(bypass.strategyProgress ? "strategies" : "sites");
  const checking = Boolean(bypass.strategyProgress);
  useEffect(() => bypass.cancelStrategyCheck, [bypass.cancelStrategyCheck]);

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
      <PageHead eyebrow="Диагностика" title={<>Проверка <em>сети</em></>} actions={
        <div className="check-tabs">
          <Segmented value={tab} options={CHECK_TABS.map(option => ({ ...option, disabled: (checking || model.running) && option.value !== tab }))} onChange={setTab} label="Режимы диагностики" />
        </div>
      } />

      {tab === "sites" || tab === "strategies" ? (
        <>
          {tab === "sites" && model.error && <Notice tone="error">{model.error}</Notice>}

          <div className="layout check-layout">
            <div className="layout__main">
              <DomainPicker model={{ ...model, running: checking || model.running }} />
            </div>
            <aside className="layout__side layout__side--sticky">
              {tab === "strategies" ? (
                <StrategyPanel bypass={bypass} domains={model.selectedDomains} onSelected={() => onNavigate("bypass")} />
              ) : <ResultsPanel model={model} fixableCount={fixTargets.length} onFix={enableProfiles} />}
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
