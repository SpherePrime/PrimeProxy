import { useEffect, useRef, useState } from "react";
import { IconCheck, IconCopy, IconDownload, IconTrash } from "../Icons";
import { Panel } from "../ui/Panel";
import type { BypassModel } from "./useBypass";

export function EngineLog({ model }: { model: BypassModel }) {
  const logRef = useRef<HTMLPreElement>(null);
  const stickRef = useRef(true);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const el = logRef.current;
    if (el && stickRef.current) el.scrollTop = el.scrollHeight;
  }, [model.logLines]);

  const [copyError, setCopyError] = useState("");
  const handleCopy = async () => {
    if (model.logLines.length === 0) return;
    setCopyError("");
    try {
      await navigator.clipboard.writeText(model.logLines.join("\n"));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch (error) {
      setCopyError(`Не удалось скопировать журнал: ${(error as Error).message}`);
    }
  };

  const handleDownload = () => {
    if (model.logLines.length === 0) return;
    const blob = new Blob([model.logLines.join("\n")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `primebypass-engine-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.log`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const state = model.running ? "идёт запись" : model.offline ? "нет связи" : "ожидание";

  return (
    <Panel
      title="Журнал"
      meta={
        <>
          <span className="chip">{model.logLines.length} строк</span>
          <button
            type="button"
            className="btn btn--ghost btn--icon"
            onClick={handleCopy}
            disabled={model.logLines.length === 0}
            aria-label="Скопировать журнал в буфер обмена"
            title={copied ? "Скопировано!" : "Скопировать журнал"}
          >
            {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
          </button>
          <button
            type="button"
            className="btn btn--ghost btn--icon"
            onClick={handleDownload}
            disabled={model.logLines.length === 0}
            aria-label="Скачать лог в файл"
            title="Скачать лог (.log)"
          >
            <IconDownload size={14} />
          </button>
          <button
            type="button"
            className="btn btn--ghost btn--icon"
            disabled={!model.logLines.length}
            onClick={model.clearLog}
            aria-label="Очистить вид журнала"
            title="Очистить вид"
          >
            <IconTrash size={15} />
          </button>
        </>
      }
    >
      {copyError && <p role="alert" className="tone-fail">{copyError}</p>}
      <div className="term">
        <div className="term__bar">
          <span className="term__lights" aria-hidden="true">
            <i />
            <i />
            <i />
          </span>
          {model.status?.engine ?? "engine"}
          <span className={`term__state ${model.running ? "tone-ok" : ""}`}>{state}</span>
        </div>
        <pre
          className="term__body engine-log"
          ref={logRef}
          onScroll={(event) => {
            const el = event.currentTarget;
            stickRef.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 24;
          }}
        >
          {model.logLines.length > 0 ? model.logLines.join("\n") : "Журнал пуст — включите обход, чтобы увидеть вывод."}
        </pre>
      </div>
      {model.dropped !== null && <p className="hint">Пропущено старых строк: {model.dropped}</p>}
    </Panel>
  );
}
