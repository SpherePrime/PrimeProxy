import { useState } from "react";
import { serviceName, STATUS_LABELS, STATUS_TONE } from "../../data/checkDomains";
import { ServiceBadge } from "../ServiceBadge";
import { IconArrowRight, IconCheck, IconCopy, IconDownload, IconSearch } from "../Icons";
import { EmptyState } from "../ui/EmptyState";
import { Notice } from "../ui/Notice";
import { Panel } from "../ui/Panel";
import { Stat } from "../ui/Stat";
import type { SiteCheckModel } from "./useSiteCheck";

interface ResultsPanelProps {
  model: SiteCheckModel;
  fixableCount: number;
  onFix: () => void;
}

export function ResultsPanel({ model, fixableCount, onFix }: ResultsPanelProps) {
  const [copied, setCopied] = useState(false);
  const progress = model.total ? Math.round((model.results.length / model.total) * 100) : 0;

  const [copyError, setCopyError] = useState("");
  const handleCopy = async () => {
    if (model.results.length === 0) return;
    const text = model.results
      .map(
        (r) =>
          `${serviceName(r.domain)} (${r.domain}): ${STATUS_LABELS[r.status] ?? r.status}${
            typeof r.ms === "number" ? ` - ${r.ms} мс` : ""
          }`,
      )
      .join("\n");
    setCopyError("");
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
      setCopyError("Нет доступа к буферу обмена. Можно скачать результаты в JSON.");
    }
  };

  const handleDownload = () => {
    if (model.results.length === 0) return;
    const json = JSON.stringify(model.results, null, 2);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `primebypass-check-results-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <Panel
      title="Результат"
      meta={
        <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
          <span className="chip">выбрано {model.selectedCount}</span>
          {model.results.length > 0 && (
            <>
              <button
                type="button"
                className="btn btn--ghost btn--icon"
                onClick={handleCopy}
                title={copied ? "Скопировано!" : "Скопировать результаты"}
                aria-label="Скопировать результаты проверки"
              >
                {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
              </button>
              <button
                type="button"
                className="btn btn--ghost btn--icon"
                onClick={handleDownload}
                title="Экспорт в JSON"
                aria-label="Скачать результаты в JSON"
              >
                <IconDownload size={14} />
              </button>
            </>
          )}
        </div>
      }
    >
      <button
        type="button"
        className="btn btn--accent btn--lg btn--block"
        onClick={() => void model.run()}
        disabled={model.running || model.selectedCount === 0}
      >
        {model.running ? <span className="spinner" /> : <IconSearch size={16} />}
        {model.running ? `Проверяю… ${model.results.length} из ${model.total}` : "Проверить доступность"}
      </button>
      {copyError && <Notice tone="error">{copyError}</Notice>}
      {model.running && (
        <div className="progress check-progress" aria-hidden="true">
          <span style={{ width: `${progress}%` }} />
        </div>
      )}

      {model.results.length > 0 ? (
        <>
          <div className="stats check-stats">
            <Stat value={model.okCount} label="доступно" tone="ok" />
            <Stat value={model.blocked.length} label="блок" tone={model.blocked.length ? "fail" : undefined} />
            <Stat value={model.slowCount} label="медленно" tone={model.slowCount ? "warn" : undefined} />
          </div>

          {model.finished && fixableCount > 0 && (
            <button type="button" className="btn btn--light btn--block fix-btn" onClick={onFix}>
              Включить профили для заблокированных · {fixableCount}
              <IconArrowRight size={14} />
            </button>
          )}

          <ul className="results">
            {model.results.map((result) => (
              <li className={`result is-${result.status}`} key={result.domain}>
                <ServiceBadge name={serviceName(result.domain)} size={26} />
                <span className="result__domain">{serviceName(result.domain)}</span>
                {typeof result.ms === "number" && <span className="result__ms">{result.ms} мс</span>}
                <span className={`chip ${STATUS_TONE[result.status] ?? ""}`}>
                  {STATUS_LABELS[result.status] ?? result.status}
                </span>
              </li>
            ))}
          </ul>
        </>
      ) : model.running ? (
        <EmptyState title="Проверяю домены" loading>
          Результаты появляются по мере готовности.
        </EmptyState>
      ) : model.finished ? (
        <EmptyState title="Ответов нет">Выберите другие домены и запустите ещё раз.</EmptyState>
      ) : (
        <EmptyState title="Ещё не проверялось">Совет: проверьте с выключенным и включённым обходом.</EmptyState>
      )}
    </Panel>
  );
}
