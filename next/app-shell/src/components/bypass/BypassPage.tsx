import { elevationBridge } from "../../electronBridge";
import { Notice } from "../ui/Notice";
import { BypassHero } from "./BypassHero";
import { EngineLog } from "./EngineLog";
import { LaunchPanel } from "./LaunchPanel";
import { ProfilesPanel } from "./ProfilesPanel";
import { useBypass } from "./useBypass";
import "../../styles/pages/bypass.css";

export function BypassPage({ visible, startRequested, onConsumed }: { visible: boolean; startRequested: boolean; onConsumed: () => void }) {
  const model = useBypass(startRequested, onConsumed, visible);
  if (!visible) return null;

  return (
    <div className="page">
      <div className="notices">
        {model.error && !model.pollError && model.status?.root !== null && <Notice tone="error" actions={
          <button type="button" className="btn btn--ghost btn--sm" onClick={model.clearError}>Закрыть</button>
        }>{model.error}</Notice>}
        {model.pollError && <Notice tone="error">{model.pollError}</Notice>}
        {model.status?.root === null && (
          <Notice tone="error">{model.status.privilege_error || "Не удалось определить права ядра."}</Notice>
        )}
        {model.isWindows && model.status?.root === false && !model.running && !elevationBridge()?.restricted && !model.error && (
          <Notice tone="hint">При включении Windows запросит права администратора для драйвера WinDivert.</Notice>
        )}
      </div>

      <BypassHero model={model} />

      <div className="layout">
        <div className="layout__main">
          <ProfilesPanel model={model} />
        </div>
        <aside className="layout__side layout__side--sticky">
          <EngineLog model={model} />
          <LaunchPanel model={model} />
        </aside>
      </div>
    </div>
  );
}
