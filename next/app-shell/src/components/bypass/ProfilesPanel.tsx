import { useRef, useState } from "react";
import {
  IconBolt,
  IconCheck,
  IconClose,
  IconDownload,
  IconGamepad,
  IconPlus,
  IconShieldCheck,
  IconUpload,
} from "../Icons";
import { Dropdown } from "../ui/Dropdown";
import { EmptyState } from "../ui/EmptyState";
import { Notice } from "../ui/Notice";
import { Panel } from "../ui/Panel";
import { SearchBox } from "../ui/SearchBox";
import { Segmented } from "../ui/Segmented";
import { Switch } from "../ui/Switch";
import {
  CustomService,
  exportCustomServicesJson,
  importCustomServicesJson,
} from "./customServices";
import { CustomServiceModal } from "./CustomServiceModal";
import { ExclusionPickerModal } from "./ExclusionPickerModal";
import { categorizeProfiles, isEnabled, isGameTarget, ProfileMode } from "./presetCatalog";
import { ProfileTile } from "./ProfileTile";
import type { BypassModel } from "./useBypass";

function formatCountdown(seconds: number): string {
  if (seconds <= 0) return "сейчас…";
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${s.toString().padStart(2, "0")}`;
}

function AutoSmartCard({
  model,
  onOpenExclusions,
}: {
  model: BypassModel;
  onOpenExclusions: () => void;
}) {
  const checkLocked = model.busy || model.autoRunning || model.offline;
  const hasExclusions = model.excludedTargets.length > 0 || model.excludedApps.length > 0;

  return (
    <div className="auto-smart">
      <div className="auto-smart__main">
        <span className="auto-smart__icon" aria-hidden="true">
          <IconBolt size={24} />
        </span>
        <div className="auto-smart__body">
          <div className="auto-smart__head">
            <h3 className="auto-smart__title">Проверка доступности</h3>
          </div>
          <p className="auto-smart__desc">
            Каждые {model.checkIntervalMinutes} мин. проверяем сайты. Для недоступных подбираем профиль и DNS, остальные открываются напрямую.
          </p>

          <div className="auto-smart__stats">
            <span className="chip chip--accent chip--sm">
              Выбрано: {model.autoBlockedCount}
            </span>
            <span className="chip chip--mute chip--sm">
              Напрямую: {model.autoDirectCount}
            </span>
            {model.excludeGames && (
              <span
                className="chip chip--ok chip--sm"
                title="Настройка «Не трогать игры» включена в Настройках"
              >
                Игры исключены
              </span>
            )}
            {model.warpFallbackTargets && model.warpFallbackTargets.length > 0 && (
              <span
                className="chip chip--sm"
                style={{ borderColor: "rgba(238, 133, 12, 0.4)", color: "#EE850C", background: "rgba(238, 133, 12, 0.12)" }}
                title="Автоматический резервный туннель Cloudflare WARP (трафик + DoH DNS)"
              >
                Резерв WARP ({model.warpFallbackTargets.length}): {model.warpFallbackTargets.join(", ")}
              </span>
            )}
            <span className="chip chip--sm">
              Следующая проверка через {formatCountdown(model.nextCheckSeconds)}
            </span>
          </div>

          {model.autoNote && (
            <div className="auto-smart__note" role="status" aria-live="polite">
              <Notice tone="hint">{model.autoNote}</Notice>
            </div>
          )}

          <div className="auto-smart__option">
            <div className="auto-smart__option-text">
              <span className="auto-smart__option-label">
                Резервный туннель WARP
              </span>
              <span className="auto-smart__option-desc">
                Если ни один профиль не подошёл, направлять трафик сервиса через Cloudflare WARP.
              </span>
            </div>
            <Switch
              on={model.autoWarpFallback}
              label="Резервный туннель WARP"
              onToggle={model.onToggleAutoWarpFallback}
              disabled={model.busy || model.autoRunning}
            />
          </div>

          <div className="auto-smart__exclusions">
            <div className="auto-smart__exclusions-head">
              <span className="auto-smart__exclusions-label">
                <IconShieldCheck size={14} />
                <span>Исключения (не обходить)</span>
              </span>
              <button
                type="button"
                className="btn btn--outline btn--xs"
                onClick={onOpenExclusions}
                disabled={model.busy || model.autoRunning}
              >
                <span>Изменить список</span>
              </button>
            </div>

            {hasExclusions ? (
              <div className="auto-smart__exclusions-list">
                {model.excludedTargets.map((target) => (
                  <span key={`target-${target}`} className="chip chip--sm exclusion-chip">
                    <span>{target}</span>
                    <button
                      type="button"
                      className="exclusion-chip__remove"
                      onClick={() => model.toggleExcludedTarget(target)}
                      aria-label={`Удалить ${target} из исключений`}
                      title="Убрать из исключений"
                    >
                      <IconClose size={11} />
                    </button>
                  </span>
                ))}
                {model.excludedApps.map((app) => (
                  <span key={`app-${app.name}`} className="chip chip--sm exclusion-chip">
                    <span className="mono">{app.name}</span>
                    {app.title ? <span className="exclusion-chip__title">({app.title})</span> : null}
                    <button
                      type="button"
                      className="exclusion-chip__remove"
                      onClick={() => model.toggleExcludedApp(app)}
                      aria-label={`Удалить ${app.name} из исключений`}
                      title="Убрать из исключений"
                    >
                      <IconClose size={11} />
                    </button>
                  </span>
                ))}
              </div>
            ) : (
              <span className="auto-smart__exclusions-empty">
                Нет исключений — при автоподборе проверяются все сервисы каталога.
              </span>
            )}
          </div>

          <div className="auto-smart__actions">
            <button
              type="button"
              className="btn btn--outline btn--sm"
              onClick={() => void model.runAutoPick({ autoStart: true, forceFull: true })}
              disabled={checkLocked}
              title={
                model.running
                  ? "Полностью перебрать конфиги DPI, DNS и при необходимости подключить WARP для заблокированных сервисов"
                  : "Запустить полную диагностику, подбор конфигов DPI, DNS и запуск обхода"
              }
            >
              {model.autoRunning ? <span className="spinner" /> : <IconBolt size={14} />}
              <span>
                {model.autoRunning
                  ? `Проверяю ${model.autoProgress.done}/${model.autoProgress.total}…`
                  : model.running
                    ? "Переподбор конфигов, DNS и WARP"
                    : "Проверить и подобрать сейчас"}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function ProfileGrid({ model }: { model: BypassModel }) {
  const locked = model.running || model.busy || model.autoRunning || !model.status;
  const actionsLocked = model.busy || model.autoRunning || !model.status;
  const categories = categorizeProfiles(model.visibleProfiles);

  return (
    <div className="profiles-wrapper">
      <div className="profiles-toolbar">
        <SearchBox
          value={model.search}
          onChange={model.setSearch}
          placeholder="Найти сервис по названию или домену…"
        />

        <div className="profiles-toolbar__actions">
          <button
            type="button"
            className="btn btn--outline btn--sm"
            onClick={() => void model.runAutoPick()}
            disabled={locked || model.offline}
            title="Определить недоступные сервисы и подобрать наилучшие пресеты под текущего провайдера"
          >
            {model.autoRunning ? <span className="spinner" /> : <IconBolt size={14} />}
            <span>
              {model.autoRunning
                ? `Проверяю ${model.autoProgress.done}/${model.autoProgress.total}…`
                : "Автоопределение блокировок"}
            </span>
          </button>
          <button
            type="button"
            className="btn btn--ghost btn--sm"
            onClick={() => model.setAllProfiles(false)}
            disabled={locked || model.enabledTargets.length === 0}
          >
            Снять всё
          </button>
        </div>
      </div>

      {categories.length === 0 && !model.customServices.some((s) => matchesSite(s, model.search)) && (
        <EmptyState title="Ничего не найдено">Измените запрос или очистите поиск.</EmptyState>
      )}
      {categories.map((category) => (
        <section key={category.title} className="category">
          <h4 className="category__title">
            {category.title}
            <span>{category.groups.length}</span>
          </h4>
          <div className="grid grid--tiles">
            {category.groups.map((group) => {
              return (
                <ProfileTile
                  key={group.target}
                  group={group}
                  enabled={isEnabled(group.target, model.enabledMap)}
                  disabled={locked}
                  gameProtected={model.excludeGames && isGameTarget(group.target)}
                  actionsDisabled={actionsLocked || (model.excludeGames && isGameTarget(group.target))}
                  onToggle={model.toggleGroup}
                  top5={model.getTop5(group.target, group.presets)}
                  activePreset={model.chosenFor(group)}
                  onSelectPreset={model.selectPreset}
                  onFailover={model.triggerFailover}
                  onBenchmarkTop5={model.benchmarkTop5}
                  benchmarking={model.benchmarkingTarget === group.target}
                  dnsState={model.dnsMap[group.target]}
                  onSelectDns={model.selectDns}
                  onTestDns={model.testDns}
                  testingDns={model.testingDnsTarget === group.target}
                  isWarpFallback={model.warpFallbackTargets?.includes(group.target)}
                  onToggleWarpTarget={model.toggleWarpForTarget}
                />
              );
            })}
          </div>
        </section>
      ))}
    </div>
  );
}

function SystemStrategies({ model }: { model: BypassModel }) {
  const query = model.search.trim().toLowerCase();
  const items = model.strategies.filter((s) => `${s.name} ${s.description}`.toLowerCase().includes(query));
  return (
    <section className="strategy-picker">
      <div className="site-toolbar">
        <h3 className="auto-smart__title">Стратегия для всей системы</h3>
        <SearchBox value={model.search} onChange={model.setSearch} placeholder="Найти стратегию…" />
      </div>
      <p className="site-note">Выберите одну стратегию для всех сайтов и приложений. Она обрабатывает HTTP, HTTPS и QUIC на портах 80 и 443 без списков сайтов. Настройки DNS не меняются.</p>
      {!model.strategies.length ? (
        <EmptyState title="Нет совместимых стратегий">Проверьте файлы пресетов и версию ядра.</EmptyState>
      ) : !items.length ? (
        <EmptyState title="Ничего не найдено">Измените запрос или очистите поиск.</EmptyState>
      ) : (
        <div className="strategy-grid">
          {items.map(({ name, description }) => (
            <button type="button" className="strategy-option" key={name}
              aria-pressed={model.systemStrategy === name} disabled={model.busy || model.running}
              onClick={() => model.chooseStrategy(name)}>
              <span className="strategy-mark">{model.systemStrategy === name && <IconCheck size={13} />}</span>
              <span><strong>{name}</strong>{description && description !== name && <small>{description}</small>}</span>
            </button>
          ))}
        </div>
      )}
      {model.running && <p className="site-note">Чтобы сменить стратегию, выключите обход.</p>}
    </section>
  );
}

function matchesSite(site: CustomService, search: string) {
  return [site.name, ...site.domains].some((value) => value.toLowerCase().includes(search.trim().toLowerCase()));
}

function MySites({ model, onAdd, onEdit }: {
  model: BypassModel;
  onAdd: () => void;
  onEdit: (site: CustomService) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string }>();
  const auto = model.effectiveMode === "auto";
  const locked = Boolean(model.siteError) || model.running || model.busy || model.autoRunning;
  const options = model.strategies.map(({ name }) => ({ label: name, value: name }));
  const sites = model.customServices.filter((s) => matchesSite(s, model.search));
  return (
    <section className="my-sites" aria-label="Мои сайты">
      <div className="site-toolbar">
        <h3 className="auto-smart__title">Мои сайты <span className="chip chip--sm">{model.customServices.length}</span></h3>
        <div className="profiles-toolbar__actions">
          <button type="button" className="btn btn--ghost btn--xs" onClick={() => input.current?.click()} disabled={locked}>
            <IconUpload size={13} /> Импорт
          </button>
          <input type="file" ref={input} hidden accept=".json,application/json" onChange={async (event) => {
            const file = event.target.files?.[0];
            event.target.value = "";
            if (!file) return;
            try {
              const result = importCustomServicesJson(await file.text());
              setMessage({ ok: result.ok, text: result.ok ? `Добавлено сайтов: ${result.count}` : result.error! });
              if (result.ok) model.setSearch("");
            } catch (error) {
              setMessage({ ok: false, text: `Не удалось прочитать файл: ${(error as Error).message}` });
            }
          }} />
          <button type="button" className="btn btn--ghost btn--xs" onClick={exportCustomServicesJson} disabled={!model.customServices.length && !model.siteError}>
            <IconDownload size={13} /> Экспорт
          </button>
          <button type="button" className="btn btn--outline btn--sm" onClick={() => { setMessage(undefined); model.setSearch(""); onAdd(); }} disabled={locked}>
            <IconPlus size={14} /> Добавить сайт
          </button>
        </div>
      </div>
      {model.siteError ? <Notice tone="warn">{model.siteError} Кнопка «Экспорт» сохранит исходный файл.</Notice> : <p className="site-note">{locked ? "Для изменения списка остановите обход или дождитесь окончания проверки."
        : auto ? "Добавьте ссылку или домен. Автоподбор проверит сайты и подберёт стратегию для недоступных. Выбрать её вручную можно в режиме «Выборочно»."
        : "Добавьте ссылку или домен. У каждого сайта своя стратегия и переключатель. Изменения применятся при включении обхода."}</p>}
      {message && <Notice tone={message.ok ? "ok" : "warn"} actions={<button type="button" className="btn btn--ghost btn--xs" onClick={() => setMessage(undefined)}>Закрыть</button>}>{message.text}</Notice>}
      {sites.map((site) => {
        const group = model.specificGroups.find((g) => g.target === site.name);
        const excluded = model.excludedTargets.includes(site.name);
        const protectedGame = model.excludeGames && isGameTarget(site.name);
        const active = isEnabled(site.name, model.enabledMap);
        return (
          <div className="my-site" key={site.id}>
            <div className="my-site__details">
              <strong>{site.name}</strong>
              {site.name === site.domains.join(", ") ? null : <span>{site.domains.join(", ") || "Добавьте домены для обхода"}</span>}
            </div>
            {protectedGame ? <span className="chip chip--sm">Игровой фильтр</span> : !group ? <span className="chip chip--sm">Не настроено</span> : auto ? (
              <span className="chip chip--sm">{excluded ? "Исключён" : model.warpFallbackTargets.includes(site.name) ? "WARP" : active ? model.chosenFor(group) : "Автоподбор"}</span>
            ) : (
              <Dropdown size="sm" label={`Стратегия: ${site.name}`} value={model.chosenFor(group)} options={options}
                disabled={locked} onChange={(name) => void model.selectPreset(site.name, name)} />
            )}
            <button type="button" className="btn btn--ghost btn--xs" disabled={locked} onClick={() => { setMessage(undefined); onEdit(site); }}>Изменить</button>
            {group && !protectedGame && <Switch on={auto ? !excluded : active} disabled={locked}
              label={`${auto ? "Проверять" : "Обходить"} ${site.name}`}
              onToggle={() => auto ? model.toggleExcludedTarget(site.name) : void model.toggleGroup(site.name)} />}
          </div>
        );
      })}
    </section>
  );
}

export function ProfilesPanel({ model }: { model: BypassModel }) {
  const [modalOpen, setModalOpen] = useState(false);
  const [editingService, setEditingService] = useState<CustomService | null>(null);
  const [exclusionModalOpen, setExclusionModalOpen] = useState(false);

  const handleOpenAdd = () => {
    setEditingService(null);
    setModalOpen(true);
  };

  const handleOpenEdit = (service: CustomService) => {
    setEditingService(service);
    setModalOpen(true);
  };

  return (
    <Panel
      title="Профили обхода"
      meta={
        <div className="profiles-panel__controls">
          <Segmented<ProfileMode>
            label="Режим"
            value={model.effectiveMode}
            onChange={model.chooseProfileMode}
            options={[
              { value: "auto", label: "Автоподбор", disabled: model.running || model.autoRunning || model.busy },
              {
                value: "profiles",
                label: "Выборочно",
                disabled: model.running || model.autoRunning || model.busy,
              },
              { value: "system", label: "Вся система", disabled: model.running || model.autoRunning || model.busy },
            ]}
          />
          {model.effectiveMode !== "system" && <button
            type="button"
            className={`btn-game-filter ${model.excludeGames ? "is-active" : ""}`}
            disabled={model.busy || model.autoRunning}
            aria-pressed={model.excludeGames}
            onClick={model.toggleExcludeGames}
            title={
              model.excludeGames
                ? "Исключать игровые сервисы и профили с игровыми портами"
                : "Включить игровой фильтр: полностью исключить игры (Steam, Epic Games, Microsoft Store) и игровой трафик из обхода"
            }
          >
            <IconGamepad size={14} />
            <span>Игровой фильтр</span>
            <span className="btn-game-filter__badge">
              {model.excludeGames ? "ВКЛ" : "ВЫКЛ"}
            </span>
          </button>}
        </div>
      }
    >
      {model.effectiveMode !== "auto" && model.autoNote && (
        <div className="notices">
          <Notice tone="hint">{model.autoNote}</Notice>
        </div>
      )}

      {model.effectiveMode !== "system" && (
        <MySites model={model} onAdd={handleOpenAdd} onEdit={handleOpenEdit} />
      )}
      {model.effectiveMode === "auto" ? (
        <AutoSmartCard model={model} onOpenExclusions={() => setExclusionModalOpen(true)} />
      ) : model.presets.length === 0 ? (
        <EmptyState title="Каталог не загружен" loading={!model.pollError}>
          {model.pollError ? "Ядро недоступно — проверьте локальный API." : "Загружаю каталог ядра…"}
        </EmptyState>
      ) : model.effectiveMode === "system" ? (
        <SystemStrategies model={model} />
      ) : (
        <ProfileGrid model={model} />
      )}

      <CustomServiceModal
        isOpen={modalOpen}
        onClose={() => setModalOpen(false)}
        service={editingService}
        auto={model.effectiveMode === "auto"}
      />

      <ExclusionPickerModal
        isOpen={exclusionModalOpen}
        onClose={() => setExclusionModalOpen(false)}
        excludedTargets={model.excludedTargets}
        excludedApps={model.excludedApps}
        catalogTargets={model.specificGroups.map((g) => g.target)}
        onToggleTarget={model.toggleExcludedTarget}
        onToggleApp={model.toggleExcludedApp}
        onClearAll={model.clearExclusions}
      />
    </Panel>
  );
}
