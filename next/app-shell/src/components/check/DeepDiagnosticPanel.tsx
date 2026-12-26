import { useState, type FormEvent } from "react";
import {
  checkDeepSite,
  fetchGameRegions,
  runBufferbloatCheck,
  type BufferbloatResponse,
  type DeepSiteResponse,
  type GameRegionInfo,
} from "../../api";
import { STATUS_LABELS, STATUS_TONE } from "../../data/checkDomains";
import { addCustomService, readCustomServices } from "../bypass/customServices";
import {
  IconCheck,
  IconCopy,
  IconDownload,
  IconGauge,
  IconGlobe,
  IconPlus,
  IconRefresh,
  IconSearch,
} from "../Icons";
import { ServiceBadge } from "../ServiceBadge";
import { EmptyState } from "../ui/EmptyState";
import { Notice } from "../ui/Notice";
import { Panel } from "../ui/Panel";
import { Stat } from "../ui/Stat";

interface DeepDiagnosticPanelProps {
  mode: "deep" | "network";
}

const QUICK_SERVICES = [
  { label: "YouTube", value: "www.youtube.com" },
  { label: "Discord", value: "discord.com" },
  { label: "Twitch", value: "www.twitch.tv" },
  { label: "Instagram", value: "www.instagram.com" },
  { label: "Steam", value: "store.steampowered.com" },
  { label: "Telegram", value: "web.telegram.org" },
] as const;

function readExistingCustomDomains(): Set<string> {
  const domains = new Set<string>();
  for (const service of readCustomServices()) {
    for (const domain of service.domains) {
      domains.add(domain.toLowerCase());
    }
  }
  return domains;
}

function gradeTone(grade: string): "ok" | "warn" | "fail" {
  const upper = grade.trim().toUpperCase();
  if (upper === "A+" || upper === "A") return "ok";
  if (upper === "B") return "warn";
  return "fail";
}

function latencyChipClass(region: GameRegionInfo): string {
  if (!region.reachable || region.latency_ms === null) return "chip--fail";
  if (region.latency_ms <= 45) return "chip--ok";
  if (region.latency_ms <= 90) return "chip--warn";
  return "chip--fail";
}

export function DeepDiagnosticPanel({ mode }: DeepDiagnosticPanelProps) {
  // Состояние вкладки «Глубокая проверка CDN».
  const [target, setTarget] = useState("www.youtube.com");
  const [deepLoading, setDeepLoading] = useState(false);
  const [deepError, setDeepError] = useState("");
  const [deepResult, setDeepResult] = useState<DeepSiteResponse | null>(null);
  const [addedDomains, setAddedDomains] = useState<Set<string>>(() => readExistingCustomDomains());
  const [addedNotice, setAddedNotice] = useState("");

  // Состояние вкладки «Буферблоат и игры».
  const [bbLoading, setBbLoading] = useState(false);
  const [bbError, setBbError] = useState("");
  const [bbResult, setBbResult] = useState<BufferbloatResponse | null>(null);

  const [regionsLoading, setRegionsLoading] = useState(false);
  const [regionsError, setRegionsError] = useState("");
  const [regions, setRegions] = useState<GameRegionInfo[] | null>(null);
  const [deepCopied, setDeepCopied] = useState(false);
  const [regionsCopied, setRegionsCopied] = useState(false);

  const handleCopyDeep = async () => {
    if (!deepResult) return;
    const text = [
      `Глубокая проверка CDN: ${deepResult.main_domain}`,
      `Доступно: ${deepResult.summary.ok}/${deepResult.results.length} | Медленно: ${deepResult.summary.slow} | Заблокировано: ${deepResult.summary.blocked}`,
      "",
      ...deepResult.results.map(
        (r) =>
          `${r.domain} [${r.role}]: ${r.status}${r.latency_ms != null ? ` ${r.latency_ms} мс` : ""}${
            r.error ? ` (${r.error})` : ""
          }`,
      ),
    ].join("\n");
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      setDeepError("Не удалось скопировать результаты в буфер обмена.");
      return;
    }
    setDeepError("");
    setDeepCopied(true);
    setTimeout(() => setDeepCopied(false), 2000);
  };

  const handleDownloadDeep = () => {
    if (!deepResult) return;
    const json = JSON.stringify(deepResult, null, 2);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `deep-cdn-${deepResult.main_domain}-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleCopyRegions = async () => {
    if (!regions || regions.length === 0) return;
    const text = regions
      .map(
        (r) =>
          `${r.name} — ${r.city} (${r.host}): ${r.reachable && r.latency_ms != null ? `${r.latency_ms} мс` : "недоступен"}`,
      )
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      setRegionsError("Не удалось скопировать замеры в буфер обмена.");
      return;
    }
    setRegionsError("");
    setRegionsCopied(true);
    setTimeout(() => setRegionsCopied(false), 2000);
  };

  const runDeep = async (rawTarget: string) => {
    const clean = rawTarget.trim();
    if (!clean) {
      setDeepError("Укажите домен, URL или выберите сервис из списка.");
      return;
    }
    setDeepLoading(true);
    setDeepError("");
    setAddedNotice("");
    try {
      const response = await checkDeepSite(clean);
      if (!response.ok) {
        setDeepError(response.error || "Не удалось выполнить глубокую проверку.");
        setDeepResult(null);
      } else {
        setDeepResult(response);
      }
    } catch (err) {
      setDeepError(err instanceof Error ? err.message : "Ошибка при проверке поддоменов.");
    } finally {
      setDeepLoading(false);
    }
  };

  const handleDeepSubmit = (event: FormEvent) => {
    event.preventDefault();
    void runDeep(target);
  };

  const handlePresetClick = (value: string) => {
    setTarget(value);
    void runDeep(value);
  };

  const handleAddCustomDomain = (domain: string) => {
    try {
      addCustomService(domain, [domain], "site");
    } catch (error) {
      setDeepError((error as Error).message);
      return;
    }
    setAddedDomains((prev) => {
      const next = new Set(prev);
      next.add(domain.toLowerCase());
      return next;
    });
    setAddedNotice(`Домен ${domain} добавлен в «Обход → Мои сайты».`);
  };

  const handleRunBufferbloat = async () => {
    setBbLoading(true);
    setBbError("");
    try {
      const response = await runBufferbloatCheck();
      if (!response.ok) {
        setBbError(response.error || "Не удалось выполнить тест Bufferbloat.");
        setBbResult(null);
      } else {
        setBbResult(response);
      }
    } catch (err) {
      setBbError(err instanceof Error ? err.message : "Ошибка при тестировании Bufferbloat.");
    } finally {
      setBbLoading(false);
    }
  };

  const handleFetchRegions = async () => {
    setRegionsLoading(true);
    setRegionsError("");
    try {
      const response = await fetchGameRegions();
      if (!response.ok) {
        setRegionsError(response.error || "Не удалось измерить пинг до игровых серверов.");
        setRegions(null);
      } else {
        setRegions(response.regions ?? []);
      }
    } catch (err) {
      setRegionsError(err instanceof Error ? err.message : "Ошибка при измерении пинга до серверов.");
    } finally {
      setRegionsLoading(false);
    }
  };

  if (mode === "deep") {
    return (
      <div className="deep-diag">
        <Panel
          title="Глубокая проверка CDN"
          note="Проверяет основной сайт, API-шлюзы и CDN-поддомены по отдельности — помогает выявить скрытую блокировку статики или видеопотоков."
          meta={
            deepResult ? (
              <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                <span className="chip chip--accent">{deepResult.main_domain}</span>
                <button
                  type="button"
                  className="btn btn--ghost btn--icon"
                  onClick={handleCopyDeep}
                  title={deepCopied ? "Скопировано!" : "Скопировать результаты"}
                  aria-label="Скопировать результаты глубокой проверки"
                >
                  {deepCopied ? <IconCheck size={14} /> : <IconCopy size={14} />}
                </button>
                <button
                  type="button"
                  className="btn btn--ghost btn--icon"
                  onClick={handleDownloadDeep}
                  title="Скачать JSON"
                  aria-label="Скачать результаты глубокой проверки в JSON"
                >
                  <IconDownload size={14} />
                </button>
              </div>
            ) : undefined
          }
        >
          <div className="deep-presets" role="group" aria-label="Быстрый выбор сервиса">
            {QUICK_SERVICES.map((preset) => {
              const active = target.trim().toLowerCase() === preset.value;
              return (
                <button
                  key={preset.value}
                  type="button"
                  className={`deep-preset ${active ? "is-active" : ""}`}
                  onClick={() => handlePresetClick(preset.value)}
                  disabled={deepLoading}
                >
                  <ServiceBadge name={preset.label} size={22} />
                  <span>{preset.label}</span>
                </button>
              );
            })}
          </div>

          <form className="deep-form" onSubmit={handleDeepSubmit}>
            <div className="field field--grow">
              <label className="field__label" htmlFor="deep-target-input">
                Домен или адрес сервиса
              </label>
              <input
                id="deep-target-input"
                type="text"
                className="input input--mono"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="youtube.com, discord.com или https://twitch.tv"
                disabled={deepLoading}
              />
            </div>
            <button
              type="submit"
              className="btn btn--accent deep-form__submit"
              disabled={deepLoading || !target.trim()}
            >
              {deepLoading ? <span className="spinner" /> : <IconSearch size={16} />}
              {deepLoading ? "Проверяю поддомены…" : "Проверить поддомены"}
            </button>
          </form>

          {deepError && (
            <div className="deep-notice">
              <Notice tone="error">{deepError}</Notice>
            </div>
          )}

          {addedNotice && (
            <div className="deep-notice">
              <Notice tone="ok">{addedNotice}</Notice>
            </div>
          )}

          {deepLoading ? (
            <EmptyState title="Опрашиваю основной домен и CDN-узлы" loading>
              Выполняется прямая HTTPS-проверка каждого поддомена из вашей сети.
            </EmptyState>
          ) : deepResult ? (
            <>
              <div className="stats deep-stats">
                <Stat value={deepResult.summary.ok} label="доступно" tone="ok" />
                <Stat
                  value={deepResult.summary.slow}
                  label="медленно"
                  tone={deepResult.summary.slow > 0 ? "warn" : undefined}
                />
                <Stat
                  value={deepResult.summary.blocked}
                  label="заблокировано"
                  tone={deepResult.summary.blocked > 0 ? "fail" : undefined}
                />
              </div>

              <ul className="deep-results">
                {deepResult.results.map((item) => {
                  const isProblem = item.status === "slow" || item.status === "blocked";
                  const isAdded = addedDomains.has(item.domain.toLowerCase());
                  return (
                    <li className={`deep-result is-${item.status}`} key={item.domain}>
                      <div className="deep-result__main">
                        <div className="deep-result__host">
                          <span className="deep-result__domain">{item.domain}</span>
                          <span className="deep-result__role">{item.role}</span>
                        </div>
                        {item.error && <div className="deep-result__err">{item.error}</div>}
                      </div>

                      <div className="deep-result__meta">
                        {item.http_code !== null && (
                          <span className="chip">HTTP {item.http_code}</span>
                        )}
                        <span className="deep-result__ms">
                          {item.latency_ms !== null ? `${item.latency_ms} мс` : "—"}
                        </span>
                        <span className={`chip ${STATUS_TONE[item.status] ?? ""}`}>
                          {STATUS_LABELS[item.status] ?? item.status}
                        </span>
                      </div>

                      {isProblem && (
                        <div className="deep-result__actions">
                          <button
                            type="button"
                            className={`btn btn--sm ${isAdded ? "btn--ghost" : "btn--outline"}`}
                            onClick={() => handleAddCustomDomain(item.domain)}
                            disabled={isAdded}
                          >
                            {isAdded ? <IconCheck size={14} /> : <IconPlus size={14} />}
                            {isAdded ? "Добавлено" : "Добавить в свои сайты"}
                          </button>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </>
          ) : (
            <EmptyState title="Выберите сервис или введите домен">
              Проверка покажет, какие именно CDN- и API-хосты не открываются, чтобы их можно было
              сразу добавить в «Мои сайты».
            </EmptyState>
          )}
        </Panel>
      </div>
    );
  }

  return (
    <div className="deep-diag">
      <Panel
        title="Тест Bufferbloat"
        note="Сравнивает задержку в покое и при скачивании потока (до 5 МБ), чтобы оценить стабильность канала в играх и голосовых звонках."
        meta={
          <button
            type="button"
            className="btn btn--accent btn--sm"
            onClick={() => void handleRunBufferbloat()}
            disabled={bbLoading}
          >
            {bbLoading ? <span className="spinner" /> : <IconGauge size={15} />}
            {bbLoading ? "Тестирую канал…" : "Запустить тест Bufferbloat"}
          </button>
        }
      >
        {bbError && (
          <div className="deep-notice">
            <Notice tone="error">{bbError}</Notice>
          </div>
        )}

        {bbLoading ? (
          <EmptyState title="Измеряю пинг в покое и под нагрузкой" loading>
            Тест занимает около 5–7 секунд: сначала 6 замеров в покое, затем скачивание с замерами RTT.
          </EmptyState>
        ) : bbResult ? (
          <>
            <div className="bufferbloat-hero">
              <div className={`bufferbloat-grade is-${gradeTone(bbResult.grade)}`}>
                <span className="bufferbloat-grade__label">ОЦЕНКА</span>
                <span className="bufferbloat-grade__value">{bbResult.grade}</span>
              </div>
              <div className="bufferbloat-diagnosis">
                <div className="bufferbloat-diagnosis__title">Вердикт по каналу</div>
                <p className="bufferbloat-diagnosis__text">{bbResult.diagnosis}</p>
              </div>
            </div>

            <div className="bufferbloat-grid">
              <div className="bb-metric">
                <span className="bb-metric__label">Пинг в покое (Idle)</span>
                <span className="bb-metric__value">
                  {bbResult.idle_ping_ms !== null ? `${bbResult.idle_ping_ms} мс` : "—"}
                </span>
              </div>
              <div className="bb-metric">
                <span className="bb-metric__label">Пинг под нагрузкой (Loaded)</span>
                <span className="bb-metric__value">
                  {bbResult.loaded_ping_ms !== null ? `${bbResult.loaded_ping_ms} мс` : "—"}
                </span>
              </div>
              <div className="bb-metric">
                <span className="bb-metric__label">Прирост (Delta)</span>
                <span className={`bb-metric__value tone-${gradeTone(bbResult.grade)}`}>
                  {bbResult.delta_ms !== null ? `+${bbResult.delta_ms} мс` : "—"}
                </span>
              </div>
              <div className="bb-metric">
                <span className="bb-metric__label">Джиттер (покой / нагр.)</span>
                <span className="bb-metric__value">
                  {bbResult.idle_jitter_ms} / {bbResult.loaded_jitter_ms} мс
                </span>
              </div>
              <div className="bb-metric">
                <span className="bb-metric__label">Потеря пакетов</span>
                <span
                  className={`bb-metric__value ${
                    bbResult.packet_loss_pct > 0 ? "tone-warn" : "tone-ok"
                  }`}
                >
                  {bbResult.packet_loss_pct}%
                </span>
              </div>
              <div className="bb-metric">
                <span className="bb-metric__label">Скорость загрузки</span>
                <span className="bb-metric__value">{bbResult.download_mbps} Мбит/с</span>
              </div>
            </div>
          </>
        ) : (
          <EmptyState title="Тест Bufferbloat ещё не запускался">
            Нажмите «Запустить тест Bufferbloat», чтобы проверить, насколько сильно проседает пинг при
            активном скачивании.
          </EmptyState>
        )}
      </Panel>

      <Panel
        title="Игровой пинг до серверов"
        note="Замер медианной задержки до 8 ключевых европейских игровых датацентров и узла Cloudflare Anycast."
        meta={
          <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
            {regions && regions.length > 0 && (
              <button
                type="button"
                className="btn btn--ghost btn--icon"
                onClick={handleCopyRegions}
                title={regionsCopied ? "Скопировано!" : "Скопировать замеры пинга"}
                aria-label="Скопировать замеры пинга"
              >
                {regionsCopied ? <IconCheck size={14} /> : <IconCopy size={14} />}
              </button>
            )}
            <button
              type="button"
              className="btn btn--outline btn--sm"
              onClick={() => void handleFetchRegions()}
              disabled={regionsLoading}
            >
              {regionsLoading ? (
                <span className="spinner" />
              ) : regions ? (
                <IconRefresh size={15} />
              ) : (
                <IconGlobe size={15} />
              )}
              {regionsLoading ? "Измеряю пинг…" : "Измерить пинг до серверов"}
            </button>
          </div>
        }
      >
        {regionsError && (
          <div className="deep-notice">
            <Notice tone="error">{regionsError}</Notice>
          </div>
        )}

        {regionsLoading ? (
          <EmptyState title="Опрашиваю игровые регионы" loading>
            Выполняются по 3 контрольных замера задержки до каждого датацентра.
          </EmptyState>
        ) : regions ? (
          <div className="regions-grid">
            {regions.map((region) => (
              <div
                className={`region-card ${region.reachable ? "is-reachable" : "is-unreachable"}`}
                key={region.id}
              >
                <div className="region-card__head">
                  <div className="region-card__title">
                    <span className="region-card__name">{region.name}</span>
                    <span className="region-card__city">{region.city}</span>
                  </div>
                  <span className={`chip ${latencyChipClass(region)}`}>
                    {region.reachable && region.latency_ms !== null
                      ? `${region.latency_ms} мс`
                      : "недоступен"}
                  </span>
                </div>
                <div className="region-card__foot">
                  <span className="region-card__host">{region.host}</span>
                  <span
                    className={`region-card__state ${
                      region.reachable ? "tone-ok" : "tone-fail"
                    }`}
                  >
                    <span className={`dot ${region.reachable ? "dot--ok" : "dot--fail"}`} />
                    {region.reachable ? "Доступен" : "Нет ответа"}
                  </span>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState title="Пинг до серверов не измерялся">
            Нажмите «Измерить пинг до серверов», чтобы увидеть текущую задержку до Франкфурта,
            Стокгольма, Хельсинки, Варшавы и других узлов.
          </EmptyState>
        )}
      </Panel>
    </div>
  );
}
