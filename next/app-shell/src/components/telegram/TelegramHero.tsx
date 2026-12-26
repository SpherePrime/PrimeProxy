import { IconCopy, IconSend } from "../Icons";
import { MetaGrid } from "../ui/MetaGrid";
import { PowerButton } from "../ui/PowerButton";
import { bytesLabel, TgModel } from "./useTgProxy";

export function TelegramHero({ model }: { model: TgModel }) {
  const { status, running, busy } = model;
  const connected = Boolean(running && status?.active && status.last_front && status.bytes_down);
  return (
    <section className={`hero tg-hero ${running ? "is-on" : ""}`} aria-busy={busy}>
      <PowerButton
        on={running}
        busy={busy}
        disabled={!model.canStart || model.opening}
        label={busy ? "подождите" : running ? "остановить" : "запустить"}
        onClick={() => void (running ? model.disconnect() : model.connect())}
      />
      <div className="hero__state">
        <span className="eyebrow">Telegram · MTProto</span>
        <h1 className="hero__word" aria-live="polite">
          {!status ? model.pollError ? "Нет связи" : "Проверка…" : connected ? <>Есть <em>трафик</em></> : running ? <>Прокси <em>запущен</em></> : "Прокси выключен"}
        </h1>
        <p className="hero__note">
          {!status ? "Действия станут доступны после получения состояния прокси." : running ? connected ? "Прокси передаёт данные. Оставьте PrimeBypass в трее, пока пользуетесь Telegram." : "Прокси ждёт подключения. Откройте Telegram и подтвердите добавление прокси." : "Запустите прокси отдельно или сразу добавьте его в Telegram. Включать обход DPI не нужно."}
        </p>
        <MetaGrid className="hero__meta" items={[
          { label: "На компьютере", value: model.address },
          { label: "Домен", value: model.domain || "авто" },
          { label: "Активных", value: status ? String(status.active) : "—" },
          { label: "Трафик", value: status ? `↑ ${bytesLabel(status.bytes_up)} ↓ ${bytesLabel(status.bytes_down)}` : "—" },
        ]} />
      </div>
      <div className="hero__side">
        <div className="tg-link">
          <span className="field__label">Telegram Desktop</span>
          <button type="button" className="btn btn--accent btn--block" disabled={busy || model.opening || !model.canStart} aria-busy={model.opening} onClick={() => void model.connect(true)}>
            <IconSend size={16} />{running ? "Открыть в Telegram" : "Запустить и открыть"}
          </button>
          <button type="button" className="btn btn--outline btn--block" disabled={busy || !model.link} onClick={() => void model.copy(model.link, "Ссылка")}>
            <IconCopy size={16} />Скопировать ссылку
          </button>
          <p className="hint">{running ? "Ссылка содержит секрет прокси. Не передавайте её другим." : "Ссылка станет доступна после запуска прокси."}</p>
        </div>
      </div>
    </section>
  );
}
