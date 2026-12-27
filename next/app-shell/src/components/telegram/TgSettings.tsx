import { useState } from "react";
import { IconChevronDown, IconCopy, IconServer } from "../Icons";
import { HelpTip } from "../HelpTip";
import { Panel } from "../ui/Panel";
import { DEFAULT_HOST, TgModel } from "./useTgProxy";

export function TgSettings({ model }: { model: TgModel }) {
  const [secret, setSecret] = useState("");
  const locked = !model.status || model.busy || model.running;

  return (
    <Panel
      title={
        <>
          Настройки прокси
          <HelpTip label="зачем свой домен">
            Для обычного подключения оставьте домен пустым. Если у вас есть свой воркер Cloudflare, укажите его домен без https://.
          </HelpTip>
        </>
      }
      note={model.running ? "Остановите прокси, чтобы изменить настройки." : "Если порт занят, укажите другой от 1 до 65535."}
    >
      <div className="tg-fields">
        <label className="field">
          <span className="field__label">Адрес</span>
          <input
            className="input input--mono"
            value={model.host}
            onChange={(event) => model.setHost(event.target.value)}
            disabled={locked || model.share}
            placeholder={DEFAULT_HOST}
          />
        </label>
        <label className="field">
          <span className="field__label">Порт</span>
          <input
            className="input input--mono"
            type="number"
            min={1}
            max={65535}
            value={model.port}
            onChange={(event) => model.setPort(event.target.value)}
            disabled={locked}
          />
        </label>
        <label className="field tg-fields__wide">
          <span className="field__label">Свой домен воркера</span>
          <input
            className="input input--mono"
            value={model.domain}
            onChange={(event) => model.setDomain(event.target.value)}
            disabled={locked}
            placeholder="необязательно: my-proxy.example.com"
          />
        </label>
      </div>

      <details className="details tg-worker">
        <summary>Сменить секрет MTProto</summary>
        <div className="details__body">
          <p className="hint">Смена секрета отключит старые ссылки. Добавьте прокси заново на каждом устройстве.</p>
          <label className="field">
            <span className="field__label">Новый секрет · 32 HEX-символа, допускается префикс dd</span>
            <input className="input input--mono" type="password" autoComplete="off" maxLength={34} value={secret} disabled={locked} onChange={event => setSecret(event.target.value)} />
          </label>
          <div className="row">
            <button type="button" className="btn btn--outline btn--sm" disabled={locked || !secret.trim()} onClick={async () => { if (await model.changeSecret(secret)) setSecret(""); }}>Сохранить секрет</button>
            <button type="button" className="btn btn--outline btn--sm" disabled={locked} onClick={async () => { if (await model.changeSecret()) setSecret(""); }}>Создать новый секрет</button>
          </div>
        </div>
      </details>

      <div className="panel__section">
        <div className="row row--center">
          <button type="button" className="btn btn--outline btn--sm" onClick={() => void model.loadWorker()}>
            <IconServer size={14} />
            Код воркера и DNS
          </button>
          {model.worker && (
            <>
              <button
                type="button"
                className="btn btn--ghost btn--sm"
                onClick={() => void model.copy(model.worker!.code, "Код воркера")}
              >
                <IconCopy size={14} />
                Код
              </button>
              <button
                type="button"
                className="btn btn--ghost btn--sm"
                onClick={() => void model.copy(model.worker!.dns, "DNS-записи")}
              >
                <IconCopy size={14} />
                DNS
              </button>
            </>
          )}
        </div>

        {model.worker && (
          <details className="details tg-worker">
            <summary>
              <IconChevronDown size={13} />
              Показать код воркера
            </summary>
            <div className="details__body">
              <pre className="term__body tg-code">{model.worker.code}</pre>
              <p className="hint">
                Путь WebSocket: <code>{model.worker.path}</code>
              </p>
            </div>
          </details>
        )}
      </div>
    </Panel>
  );
}
