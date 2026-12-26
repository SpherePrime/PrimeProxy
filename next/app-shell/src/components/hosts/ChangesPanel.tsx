import { useState } from "react";
import { filesBridge } from "../../electronBridge";
import { IconCheck, IconExternal, IconRefresh } from "../Icons";
import { Notice } from "../ui/Notice";
import { Panel } from "../ui/Panel";
import { Stat } from "../ui/Stat";
import type { HostsModel } from "./useHosts";

export function ChangesPanel({ model }: { model: HostsModel }) {
  const file = model.file;
  const files = filesBridge();
  const [openError, setOpenError] = useState("");

  async function openFile() {
    if (!files || !file) return;
    setOpenError("");
    try {
      const result = await files.open(file.path);
      if (!result.ok) throw new Error(result.error || file.path);
    } catch (error) {
      setOpenError(`Не удалось открыть hosts: ${(error as Error).message}`);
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
            disabled={model.busy}
            onClick={() => void model.reload()}
            aria-label="Перечитать файл hosts"
            title="Перечитать"
          >
            <IconRefresh size={15} />
          </button>
        </>
      }
    >
      {openError && <Notice tone="error">{openError}</Notice>}
      {model.repairs.length > 0 && (
        <Notice tone="warn">
          В hosts остались локальные адреса 127.0.0.2. При применении они будут заменены через Cloudflare DNS
          для следующих доменов: {model.repairs.join(", ")}.
        </Notice>
      )}
      {file?.error && <Notice tone="warn">{file.error}</Notice>}

      <div className="stats changes__stats">
        <Stat value={model.loaded ? model.current.size : "—"} label="доменов" />
        <Stat value={model.added.length} label="добавится" tone={model.added.length ? "ok" : undefined} />
        <Stat value={model.removed.length} label="уберётся" tone={model.removed.length ? "fail" : undefined} />
      </div>

      <p className="changes__summary">
        {!model.loaded
          ? model.error || file?.error || file?.content === null ? "Файл недоступен. Нажмите «Перечитать», чтобы повторить." : "Читаю текущее состояние…"
          : model.dirty
            ? "Примените изменения, чтобы обновить hosts."
            : "Всё применено, изменений нет."}
      </p>

      {model.confirmOpen ? (
        <div className="confirm">
          <p>Записать изменения? При первой записи сохраняется резервная копия.</p>
          <div className="row row--center">
            <button type="button" className="btn btn--accent" disabled={model.busy || !model.loaded} onClick={() => void model.apply()}>
              {model.busy ? <span className="spinner" /> : <IconCheck size={16} />}
              {model.busy ? "Записываю…" : "Да, применить"}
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
            onClick={() => model.setConfirmOpen(true)}
          >
            <IconCheck size={16} />
            Применить
          </button>
          {model.dirty && (
            <button type="button" className="btn btn--ghost" onClick={model.reset} disabled={model.busy}>
              Сбросить
            </button>
          )}
        </div>
      )}
    </Panel>
  );
}
