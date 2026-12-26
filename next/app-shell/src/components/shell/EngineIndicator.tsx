import type { EngineSnapshot } from "../../hooks/useEngineStatus";

interface EngineIndicatorProps {
  engine: EngineSnapshot;
  onOpen: () => void;
}

export function EngineIndicator({ engine, onOpen }: EngineIndicatorProps) {
  const services = [engine.status?.running && "Обход", engine.tgRunning && "Telegram", engine.warpRunning && "WARP"].filter(Boolean);
  const offline = engine.link === "offline";
  const checking = engine.link === "checking";
  const running = services.length > 0 && !engine.incomplete;
  const label = offline ? "Ядро недоступно" : checking ? "Проверка ядра" : engine.incomplete ? "Не все статусы доступны"
    : services.length === 0 ? "Всё выключено" : services.length === 1 ? `${services[0]} включён` : `Активно: ${services.length} из 3`;
  const dotClass = offline ? "dot--fail" : checking || engine.incomplete ? "dot--warn" : "";
  return (
    <button
      type="button"
      className={`indicator ${running ? "is-on" : ""} ${offline ? "is-off-core" : ""}`}
      onClick={onOpen}
      aria-label={label}
      title={services.length ? `Включено: ${services.join(", ")}` : label}
    >
      <span className={`dot ${dotClass}`} aria-hidden="true" />
      <span className="indicator__label">{label}</span>
    </button>
  );
}
