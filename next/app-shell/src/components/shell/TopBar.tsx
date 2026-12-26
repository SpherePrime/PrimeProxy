import type { EngineSnapshot } from "../../hooks/useEngineStatus";
import { IconSettings } from "../Icons";
import { EngineIndicator } from "./EngineIndicator";
import { NavTabs } from "./NavTabs";
import { PageId } from "./pages";
import { PrimeMark } from "./PrimeMark";
import { WindowButtons } from "./WindowButtons";

interface TopBarProps {
  current: PageId;
  engine: EngineSnapshot;
  onNavigate: (page: PageId) => void;
  onOpenSettings?: () => void;
}

export function TopBar({ current, engine, onNavigate, onOpenSettings }: TopBarProps) {
  return (
    <header className="topbar">
      <div className="brand">
        <PrimeMark />
        <span className="brand__name">
          <b>Prime</b>Bypass
        </span>
      </div>
      <NavTabs current={current} onNavigate={onNavigate} />
      <div className="topbar__end">
        <EngineIndicator engine={engine} onOpen={() => onNavigate(engine.status?.running ? "bypass" : engine.tgRunning ? "telegram" : engine.warpRunning ? "cloudflare" : "bypass")} />
        <button
          type="button"
          className="topbar__icon-btn"
          title="Настройки"
          aria-label="Настройки"
          onClick={onOpenSettings}
        >
          <IconSettings size={16} />
        </button>
        <WindowButtons />
      </div>
    </header>
  );
}
