import { useState } from "react";
import { SERVICES } from "../../data/hostsServices";
import { filesBridge } from "../../electronBridge";
import { IconCheck, IconExternal, IconRefresh } from "../Icons";
import { Notice } from "../ui/Notice";
import { Panel } from "../ui/Panel";
import { Stat } from "../ui/Stat";
import type { HostsModel } from "./useHosts";

function DnsWarning({ unresolved }: { unresolved: Set<string> }) {
  return (
    <Notice tone="warn">
      <strong>Не удалось получить IP-адреса</strong>
      <p>Файл hosts не изменён. Проверьте подключение и повторите попытку или отключите указанные сервисы.</p>
      <ul className="changes__domains" tabIndex={0} aria-label={`Домены без IP-адреса: ${unresolved.size}`}>
        {SERVICES.map((service) => {
          const failed = service.domains.filter((domain) => unresolved.has(domain));
          if (!failed.length) return null;
          return (
            <li key={service.id}>
              <strong>{service.title}</strong>
              {failed.map((domain) => <code key={domain}>{domain}</code>)}
            </li>
          );
        })}
      </ul>
    </Notice>
  );
}

export function ChangesPanel({ model }: { model: HostsModel }) {
  const file = model.file;
  const files = filesBridge();
  const [openError, setOpenError] = useState("");
  const retry = model.unresolved.size > 0;
  const error = model.error || file?.error || (file?.content === null ? "Не удалось прочитать файл hosts." : null);
  const readFailed = !model.loaded && Boolean(error);
  const busyLabel = model.phase === "dns" ? "Проверка DNS…" : "Запись…";

  async function openFile() {
    if (!files || !file) return;
    setOpenError("");
    try {
      const result = await files.open(file.path);
      if (!result.ok) throw new Error(result.error || file.path);
    } catch (error) {
      setOpenError(`Не удалось открыть hosts: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  return (
    <Panel
      className={model.dirty ? "changes is-dirty" : "changes"}
      title="Изменения"
      meta={
        <>
          {files && file && (
            <button
              type="button"
              className="btn btn--ghost btn--icon"
              onClick={openFile}
              aria-label="Открыть файл hosts"
              title="Открыть файл hosts"
            >
              <IconExternal size={15} />
            </button>
          )}
          <button
            type="button"
            className="btn btn--ghost btn--icon"
            disabled={model.busy || (!model.loaded && !readFailed)}
            onClick={() => void model.reload()}
            aria-label="Перечитать файл hosts"
            title="Перечитать"
          >
            <IconRefresh size={15} />
          </button>
        </>
      }
    >
      <div className="stats changes__stats">
        <Stat value={model.loaded ? model.current.size : "—"} label="в hosts" />
        <Stat value={model.loaded ? model.added.length : "—"} label="добавится" tone={model.added.length ? "ok" : undefined} />
        <Stat value={model.loaded ? model.removed.length : "—"} label="уберётся" tone={model.removed.length ? "fail" : undefined} />
      </div>

      <div className="changes__feedback">
        {openError && <Notice tone="error">{openError}</Notice>}
        {model.loaded && model.repairs.length > 0 && !retry && (
          <Notice tone="warn">
            <details>
              <summary>Замена 127.0.0.2 через DNS: {model.repairs.length}</summary>
              <div className="changes__domains" tabIndex={0}>{model.repairs.join(", ")}</div>
            </details>
          </Notice>
        )}
        {error ? (
          <Notice tone="error">{error}</Notice>
        ) : retry ? (
          <DnsWarning unresolved={model.unresolved} />
        ) : model.notice ? (
          <Notice tone="ok">{model.notice}</Notice>
        ) : !model.confirmOpen && (
          <p className="changes__summary" role="status">
            {model.busy
              ? model.phase === "dns" ? "Получаем адреса через Cloudflare DNS…" : "Обновляем hosts…"
              : !model.loaded ? "Читаем файл hosts…"
              : model.dirty ? "Изменения ещё не записаны в hosts."
              : "Все изменения применены."}
          </p>
        )}
      </div>

      {readFailed ? (
        <button type="button" className="btn btn--outline btn--block" onClick={() => void model.reload()} disabled={model.busy}>
          <IconRefresh size={16} /> Перечитать hosts
        </button>
      ) : model.confirmOpen ? (
        <div className="confirm">
          <p>Записать изменения? При первой записи сохраняется резервная копия.</p>
          <div className="row row--center">
            <button type="button" className="btn btn--accent" disabled={model.busy || !model.loaded} onClick={() => void model.apply()}>
              <IconCheck size={16} /> Да, применить
            </button>
            <button type="button" className="btn btn--ghost" onClick={() => model.setConfirmOpen(false)} disabled={model.busy}>
              Отмена
            </button>
          </div>
        </div>
      ) : (
        <div className="row row--center">
          <button
            type="button"
            className="btn btn--accent btn--lg changes__apply"
            disabled={model.busy || !model.loaded || !model.dirty}
            onClick={() => retry ? void model.apply() : model.setConfirmOpen(true)}
            title={retry ? "Повторить проверку DNS и применить изменения" : undefined}
          >
            {model.busy ? <span className="spinner" /> : retry ? <IconRefresh size={16} /> : <IconCheck size={16} />}
            {model.busy ? busyLabel : retry ? "Повторить" : "Применить"}
          </button>
          {model.loaded && model.dirty && (
            <button type="button" className="btn btn--ghost" onClick={() => void model.reload()} disabled={model.busy}>
              Сбросить
            </button>
          )}
        </div>
      )}
    </Panel>
  );
}
