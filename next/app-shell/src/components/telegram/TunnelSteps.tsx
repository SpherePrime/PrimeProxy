import { ExternalLink } from "lucide-react";
import { Notice } from "../ui/Notice";
import { Panel } from "../ui/Panel";
import type { TgModel } from "./useTgProxy";

export function TunnelSteps({ model }: { model: TgModel }) {
  const steps = [
    <>Нажмите «{model.running ? "Открыть в Telegram" : "Запустить и открыть"}». Прокси использует адрес <code>{model.address}</code>.</>,
    <>В Telegram подтвердите подключение к прокси. Если окно не открылось, вставьте скопированную ссылку в «Избранное» и нажмите на неё.</>,
    <>После смены адреса или порта добавьте новую ссылку. Перед остановкой отключите прокси в настройках Telegram.</>,
  ];
  return (
    <Panel title="Как подключить Telegram">
      <ol className="steps">
        {steps.map((step, index) => (
          <li className="step" key={index}>
            <span className="step__num">{String(index + 1).padStart(2, "0")}</span>
            <span className="step__text">{step}</span>
          </li>
        ))}
      </ol>
      <Notice tone="hint">Без прокси в Telegram: в Cloudflare WARP выберите «Сайты и приложения», добавьте Telegram.exe и подключите туннель. Отключите прокси в клиенте и перезапустите его.</Notice>
      <p className="tg-sponsor"><a className="btn btn--outline btn--sm" href="https://t.me/SpherePrime" target="_blank" rel="noopener noreferrer"><ExternalLink size={15} aria-hidden /> Канал проекта SpherePrime</a></p>
      {model.running && model.status?.last_front && <Notice tone="hint">Последний маршрут: {model.status.last_front}</Notice>}
      {model.status?.last_error && <Notice tone="warn">Последняя ошибка: {model.status.last_error}</Notice>}
    </Panel>
  );
}
