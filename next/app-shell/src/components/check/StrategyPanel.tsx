import { strategyLabel } from "../bypass/strategyCheck";
import type { BypassModel } from "../bypass/useBypass";
import { IconBolt } from "../Icons";
import { Notice } from "../ui/Notice";
import { Panel } from "../ui/Panel";

interface StrategyPanelProps {
  bypass: BypassModel;
  domains: string[];
  onSelected: () => void;
}

export function StrategyPanel({ bypass, domains, onSelected }: StrategyPanelProps) {
  const { strategyProgress: progress, strategyReport, strategies, strategyLocked, strategyError } = bypass;
  const report = strategyReport?.domains.length === domains.length &&
    domains.every((domain, i) => domain === strategyReport.domains[i]) ? strategyReport : undefined;
  const count = strategies.length;
  const problem = bypass.pollError || strategyError || (bypass.status && bypass.presets.length && !count ? "Нет доступных стратегий." : "");
  const select = async (name: string) => {
    if (await bypass.runStrategyCheck(domains, name)) onSelected();
  };

  return (
    <Panel title={report?.top.length === 3 ? "Топ-3" : "Стратегии"} meta={<span className="chip">Сайтов: {domains.length}</span>}>
      <div className="strategy-check">
        {problem && <Notice tone="error">{problem}</Notice>}
        {progress ? (
          <>
            <div className="strategy-check__status" role="status">
              <span className="spinner" />
              <strong>{progress.cancelling ? "Останавливаем…" : progress.applying ? "Применяем…" : strategyLabel(progress.name) || "Подготовка…"}</strong>
              {!progress.applying && <span>{Math.min(progress.index + 1, count)} / {count}</span>}
            </div>
            {!progress.applying && <>
              <div className="progress" aria-hidden="true"><span style={{ width: `${100 * progress.index / count}%` }} /></div>
              <button type="button" className="btn btn--outline btn--block" disabled={progress.cancelling} onClick={bypass.cancelStrategyCheck}>Отменить</button>
            </>}
          </>
        ) : (
          <>
            {report ? <>
              {report.top.length ? (
                <>
                  <p className="hint">Ответили по HTTPS · среднее время. В рейтинге недоступный сайт стоит 3,5 с.</p>
                  <ol className="strategy-check__list">
                    {report.top.map(({ name, opened, ms }, index) => (
                      <li key={name}>
                        <span className="strategy-check__rank">{index + 1}</span>
                        <div><strong title={name}>{strategyLabel(name)}</strong><small>{opened} из {domains.length} · {Math.round(ms)} мс</small></div>
                        <button type="button" className={`btn btn--sm ${index ? "btn--outline" : "btn--accent"}`}
                          disabled={strategyLocked} onClick={() => void select(name)}>
                          {bypass.running ? "Применить" : "Выбрать"}
                        </button>
                      </li>
                    ))}
                  </ol>
                  <p className="hint">{bypass.running ? "Применить для всей системы с перезапуском обхода." : "Режим «Вся система»"}</p>
                </>
              ) : <Notice tone="warn">Ни один сайт не ответил. Проверьте подключение.</Notice>}
              {report.failed > 0 && <p className="hint">Не запустилось стратегий: {report.failed}</p>}
            </> : (
              <p className="hint">{!bypass.status && !problem ? "Загружаем стратегии…" : bypass.autoRunning ? "Идёт автоподбор профилей…" : !domains.length ? "Выберите сайты для проверки." :
                "Топ-3 по числу доступных сайтов и скорости ответа."}</p>
            )}
            <button type="button" className={`btn btn--block ${report ? "btn--outline" : "btn--accent btn--lg"}`}
              disabled={strategyLocked || !domains.length} onClick={() => void bypass.runStrategyCheck(domains)}>
              <IconBolt size={16} />{report ? "Проверить снова" : "Подобрать"}{count > 0 && ` · ${count}`}
            </button>
          </>
        )}
        {!report && !progress?.applying && <p className="hint">Временно переключим обход для всей системы, затем вернём прежние настройки.</p>}
      </div>
    </Panel>
  );
}
