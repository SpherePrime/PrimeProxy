import { useRef, useState } from "react";
import {
  IconArrowRight,
  IconBolt,
  IconCheck,
  IconClose,
  IconDownload,
  IconGamepad,
  IconGlobe,
  IconPlus,
  IconShieldCheck,
  IconUpload,
} from "../Icons";
import { ServiceBadge } from "../ServiceBadge";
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
import { categorizeProfiles, GAME_TARGETS, isEnabled, isGameTarget, mapExeToCatalogTarget, ProfileMode, systemExclusions } from "./presetCatalog";
import { ProfileTile } from "./ProfileTile";
import { strategyLabel } from "./strategyCheck";
import type { BypassModel } from "./useBypass";

function formatCountdown(seconds: number): string {
  if (seconds <= 0) return "сейчас…";
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${s.toString().padStart(2, "0")}`;
}

function GameFilter({ model }: { model: BypassModel }) {
  return (
    <button
      type="button"
      className="profile-rule btn-game-filter"
      disabled={model.busy || model.autoRunning}
      aria-pressed={model.excludeGames}
      aria-label="Игровой фильтр"
      aria-describedby="game-filter-description"
      onClick={model.toggleExcludeGames}
      title="Исключить игровые сервисы и профили с игровыми портами"
    >
      <IconGamepad size={20} />
      <span className="profile-rule__text">
        Игровой фильтр
        <span id="game-filter-description">{model.running ? "Перезапустит обход" : "Игры без обхода"}</span>
      </span>
      <span className={`switch ${model.excludeGames ? "is-on" : ""}`} aria-hidden="true" />
    </button>
  );
}

function ExclusionRules({ model, onOpen, locked }: {
  model: BypassModel;
  onOpen: () => void;
  locked: boolean;
}) {
  const system = model.effectiveMode === "system";
  const entries = [
    ...model.excludedTargets.map((target) => ({
      key: `target-${target}`, name: target, remove: () => model.toggleExcludedTarget(target),
    })),
    ...model.excludedApps.map((app) => ({
      key: `app-${app.name}`, name: app.name, remove: () => model.toggleExcludedApp(app),
    })),
  ];
  return (
    <div className="profile-rules" role="group" aria-label="Правила обхода">
      <button
        type="button"
        className="profile-rule"
        onClick={onOpen}
        disabled={locked}
        aria-haspopup="dialog"
      >
        <IconShieldCheck size={20} />
        <span className="profile-rule__text">
          Исключения
          <span>{system ? `Доменов без обхода: ${model.excludedDomains.length}` : "Без автоподбора"}</span>
        </span>
        <span className="profile-rule__count"><span className="sr-only">В списке: </span>{entries.length}</span>
        <IconArrowRight size={16} />
      </button>
      <GameFilter model={model} />
      {!system && (
        <button
          type="button"
          className="profile-rule"
          role="switch"
          aria-checked={model.autoWarpFallback}
          aria-label="Резервный туннель WARP"
          onClick={model.onToggleAutoWarpFallback}
          disabled={model.busy || model.autoRunning}
        >
          <IconGlobe size={19} />
          <span className="profile-rule__text">
            Резерв WARP
            <span>Если профиль не помог</span>
          </span>
          <span className={`switch ${model.autoWarpFallback ? "is-on" : ""}`} aria-hidden="true" />
        </button>
      )}
      {entries.length > 0 && (
        <div className="profile-rules__selected">
          {entries.slice(0, 3).map((entry) => (
            <button
              key={entry.key}
              type="button"
              className="exclusion-chip"
              onClick={entry.remove}
              disabled={locked}
              aria-label={`Удалить ${entry.name} из исключений`}
              title={`Убрать из исключений: ${entry.name}`}
            >
              <span>{entry.name}</span>
              <IconClose size={13} />
            </button>
          ))}
          {entries.length > 3 && (
            <button type="button" className="exclusion-chip" disabled={locked} onClick={onOpen} aria-haspopup="dialog">
              Ещё {entries.length - 3}
            </button>
          )}
        </div>
      )}
    </div>
  );
}

function AutoSmartCard({ model }: { model: BypassModel }) {
  return (
    <section className="auto-smart">
      <div className="auto-smart__head">
        <span className="auto-smart__icon" aria-hidden="true"><IconBolt size={20} /></span>
        <div className="auto-smart__body">
          <h3 className="auto-smart__title">Проверка доступности</h3>
          <p className="auto-smart__desc">
            Проверяем сайты каждые {model.checkIntervalMinutes} мин. Для недоступных подбираем профиль и DNS.
          </p>
        </div>
        <button
          type="button"
          className="btn btn--outline btn--sm"
          onClick={() => void model.runAutoPick({ autoStart: true, forceFull: true })}
          disabled={model.busy || model.autoRunning || model.offline || !model.status}
          title={model.running
            ? "Заново подобрать профили и DNS для заблокированных сервисов"
            : "Подобрать профили и DNS для недоступных сервисов, затем включить обход"}
        >
          {model.autoRunning && <span className="spinner" />}
          {model.autoRunning
            ? `Проверяю ${model.autoProgress.done}/${model.autoProgress.total}…`
            : model.running ? "Подобрать заново" : "Подобрать и включить"}
        </button>
      </div>
      <div className="auto-smart__stats">
        <span>Выбрано: <strong>{model.autoBlockedCount}</strong></span>
        <span>Напрямую: <strong>{model.autoDirectCount}</strong></span>
        <span>Следующая проверка через <strong>{formatCountdown(model.nextCheckSeconds)}</strong></span>
        {model.warpFallbackTargets.length > 0 && (
          <span className="auto-smart__warp">Резерв WARP ({model.warpFallbackTargets.length}): {model.warpFallbackTargets.join(", ")}</span>
        )}
      </div>
    </section>
  );
}

function ProfileTools({ model, selectedOnly, onToggleSelected }: {
  model: BypassModel;
  selectedOnly: boolean;
  onToggleSelected: () => void;
}) {
  const locked = model.running || model.busy || model.autoRunning || !model.status;
  return (
    <>
      <div className="profiles-toolbar">
        <SearchBox
          value={model.search}
          onChange={model.setSearch}
          placeholder="Сервис или домен"
        />

        <div className="profiles-toolbar__actions">
          <button
            type="button"
            className="btn btn--outline btn--sm"
            onClick={() => void model.runAutoPick()}
            disabled={locked || model.offline || !model.presets.length}
            title="Проверить сервисы с учётом исключений автоподбора и выбрать недоступные"
          >
            {model.autoRunning ? <span className="spinner" /> : <IconBolt size={14} />}
            <span>
              {model.autoRunning
                ? `Проверяю ${model.autoProgress.done}/${model.autoProgress.total}…`
                : "Найти блокировки"}
            </span>
          </button>
          <button
            type="button"
            className="btn btn--ghost btn--sm"
            onClick={() => model.setAllProfiles(false)}
            disabled={locked || model.enabledTargets.length === 0}
            title="Снять выбор со всех сервисов и сайтов, включая скрытые поиском"
          >
            Снять всё
          </button>
        </div>
      </div>

      <div className="profile-rules">
        <button
          type="button"
          className="profile-rule"
          aria-label="Только выбранные"
          aria-describedby="selected-services-count"
          aria-pressed={selectedOnly}
          onClick={onToggleSelected}
        >
          <IconCheck size={20} />
          <span className="profile-rule__text">
            Только выбранные
            <span>Сервисы и мои сайты</span>
          </span>
          <span className="profile-rule__count" id="selected-services-count"><span className="sr-only">Выбрано: </span>{model.enabledTargets.length}</span>
          <span className={`switch ${selectedOnly ? "is-on" : ""}`} aria-hidden="true" />
        </button>
        <GameFilter model={model} />
      </div>
    </>
  );
}

function ProfileGrid({ model, selectedOnly, hasSites, onShowAll }: {
  model: BypassModel;
  selectedOnly: boolean;
  hasSites: boolean;
  onShowAll: () => void;
}) {
  const actionsLocked = model.busy || model.autoRunning || !model.status;
  const locked = model.running || actionsLocked;
  const categories = categorizeProfiles(model.visibleProfiles.filter((g) => !selectedOnly || isEnabled(g.target, model.enabledMap)));

  return (
    <div className="profiles-wrapper">
      {categories.length === 0 && !hasSites && (
        <EmptyState title={selectedOnly && !model.enabledTargets.length ? "Пока ничего не выбрано" : "Ничего не найдено"}>
          <button type="button" className="btn btn--outline btn--sm" onClick={onShowAll}>Показать все сервисы</button>
        </EmptyState>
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

function SystemStrategies({ model, onOpenExclusions, locked }: {
  model: BypassModel;
  onOpenExclusions: () => void;
  locked: boolean;
}) {
  const normalize = (value: string) => value.toLowerCase().replace(/[\s·]+/g, "");
  const query = normalize(model.search);
  const items = model.strategies.filter(({ name }) => normalize(name).includes(query) || normalize(strategyLabel(name)).includes(query));
  return (
    <section className="strategy-picker">
      <div className="site-toolbar">
        <h3 className="auto-smart__title">Стратегии <span className="chip chip--sm">{items.length}</span></h3>
        <SearchBox value={model.search} onChange={model.setSearch} placeholder="Поиск стратегии" />
      </div>
      <ExclusionRules model={model} onOpen={onOpenExclusions} locked={locked} />
      {model.running && <p className="site-note">Чтобы сменить стратегию или изменить исключения, выключите обход.</p>}
      {!model.strategies.length ? (
        <EmptyState title="Нет совместимых стратегий">Проверьте файлы пресетов и версию ядра.</EmptyState>
      ) : !items.length ? (
        <EmptyState title="Ничего не найдено">Измените запрос или очистите поиск.</EmptyState>
      ) : (
        <div className="strategy-grid">
          {items.map(({ name, description }) => (
            <button type="button" className="strategy-option" key={name} title={`${name}\n${description}`}
              aria-pressed={model.systemStrategy === name} disabled={locked}
              onClick={() => model.chooseStrategy(name)}>
              <span className="strategy-mark">{model.systemStrategy === name && <IconCheck size={13} />}</span>
              <strong>{strategyLabel(name)}</strong>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

function matchesSite(site: CustomService, search: string) {
  return [site.name, ...site.domains].some((value) => value.toLowerCase().includes(search.trim().toLowerCase()));
}

function MySites({ model, sites, onAdd, onEdit, onShowAll }: {
  sites: CustomService[];
  onShowAll: () => void;
  model: BypassModel;
  onAdd: () => void;
  onEdit: (site: CustomService) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string }>();
  const auto = model.effectiveMode === "auto";
  const count = model.customServices.length;
  const locked = Boolean(model.siteError) || model.running || model.busy || model.autoRunning;
  const options = model.strategies.map(({ name }) => ({ label: strategyLabel(name), value: name }));
  return (
    <section className="my-sites" aria-label="Мои сайты">
      <div className="site-toolbar">
        <h3 className="auto-smart__title">
          Мои сайты
          <span className="chip chip--sm">{sites.length === count ? count : `${sites.length} из ${count}`}</span>
        </h3>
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
              if (result.ok) onShowAll();
            } catch (error) {
              setMessage({ ok: false, text: `Не удалось прочитать файл: ${(error as Error).message}` });
            }
          }} />
          <button type="button" className="btn btn--ghost btn--xs" onClick={exportCustomServicesJson} disabled={!model.customServices.length && !model.siteError}>
            <IconDownload size={13} /> Экспорт
          </button>
          <button type="button" className="btn btn--accent btn--sm" onClick={() => { setMessage(undefined); onShowAll(); onAdd(); }} disabled={locked} aria-haspopup="dialog">
            <IconPlus size={14} /> Добавить сайт
          </button>
        </div>
      </div>
      {model.siteError ? <Notice tone="warn">{model.siteError} «Экспорт» сохранит исходный файл.</Notice> : locked && (
        <p className="site-note">Для редактирования остановите обход или проверку.</p>
      )}
      {message && <Notice tone={message.ok ? "ok" : "warn"} actions={<button type="button" className="btn btn--ghost btn--xs" onClick={() => setMessage(undefined)}>Закрыть</button>}>{message.text}</Notice>}
      {sites.map((site) => {
        const group = model.specificGroups.find((g) => g.target === site.name);
        const excluded = model.excludedTargets.includes(site.name);
        const viaApp = auto && model.excludedApps.some((app) => mapExeToCatalogTarget(app.name, model.customServices) === site.name);
        const protectedGame = model.excludeGames && isGameTarget(site.name);
        const active = isEnabled(site.name, model.enabledMap);
        const autoStatus = viaApp ? "Исключён по приложению" : excluded ? "Исключён"
          : model.warpFallbackTargets.includes(site.name) ? "WARP"
          : auto && active && group ? strategyLabel(model.chosenFor(group)) : "Автоподбор";
        return (
          <div className="my-site" key={site.id}>
            <ServiceBadge name={site.name} size={30} />
            <div className="my-site__details">
              <strong>{site.name}</strong>
              {site.name === site.domains.join(", ") ? null : <span>{site.domains.join(", ") || "Добавьте домены для обхода"}</span>}
            </div>
            {protectedGame ? <span className="chip chip--sm">Игровой фильтр</span> : !group ? <span className="chip chip--sm">Не настроено</span> : auto ? (
              <span className="chip chip--sm">{autoStatus}</span>
            ) : (
              <Dropdown size="sm" label={`Стратегия: ${site.name}`} value={model.chosenFor(group)} options={options}
                disabled={locked} onChange={(name) => void model.selectPreset(site.name, name)} />
            )}
            <button type="button" className="btn btn--ghost btn--xs" disabled={locked} onClick={() => { setMessage(undefined); onEdit(site); }}>Изменить</button>
            {group && !protectedGame && <Switch on={auto ? !excluded && !viaApp : active} disabled={locked || viaApp}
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
  const [selectedOnly, setSelectedOnly] = useState(false);
  const system = model.effectiveMode === "system";
  const selective = model.effectiveMode === "profiles";
  const modeLocked = model.running || model.autoRunning || model.busy;
  const exclusionsLocked = model.busy || model.autoRunning || (system && model.running);
  const sites = model.customServices.filter((site) =>
    !selective || (matchesSite(site, model.search) && (!selectedOnly || model.enabledTargets.includes(site.name))),
  );
  const showAll = () => {
    model.setSearch("");
    setSelectedOnly(false);
  };
  const openSite = (service: CustomService | null) => {
    setEditingService(service);
    setModalOpen(true);
  };
  const openExclusions = () => setExclusionModalOpen(true);

  return (
    <Panel
      className="profiles-panel"
      title="Профили обхода"
      meta={
        <Segmented<ProfileMode>
          label="Режим"
          value={model.effectiveMode}
          onChange={(mode) => {
            setSelectedOnly(false);
            model.chooseProfileMode(mode);
          }}
          options={[
            { value: "auto", label: "Автоподбор", disabled: modeLocked },
            { value: "profiles", label: "Выборочно", disabled: modeLocked },
            { value: "system", label: "Вся система", disabled: modeLocked },
          ]}
        />
      }
    >
      <div className="profiles-panel__body">
        {model.effectiveMode === "auto" && (
          <>
            <AutoSmartCard model={model} />
            <ExclusionRules model={model} onOpen={openExclusions} locked={exclusionsLocked} />
          </>
        )}
        {selective && (
          <ProfileTools model={model} selectedOnly={selectedOnly} onToggleSelected={() => setSelectedOnly(!selectedOnly)} />
        )}
        {model.autoNote && <Notice tone="hint">{model.autoNote}</Notice>}
        {!system && (
          <MySites model={model} sites={sites} onAdd={() => openSite(null)} onEdit={openSite} onShowAll={showAll} />
        )}
        {model.effectiveMode !== "auto" && (
          model.presets.length === 0 ? (
            <EmptyState title="Каталог не загружен" loading={!model.pollError}>
              {model.pollError ? "Ядро недоступно — проверьте локальный API." : "Загружаю каталог ядра…"}
            </EmptyState>
          ) : system ? (
            <SystemStrategies model={model} onOpenExclusions={openExclusions} locked={exclusionsLocked} />
          ) : (
            <ProfileGrid model={model} selectedOnly={selectedOnly} hasSites={sites.length > 0} onShowAll={showAll} />
          )
        )}
      </div>

      <CustomServiceModal
        isOpen={modalOpen}
        onClose={() => setModalOpen(false)}
        service={editingService}
      />

      {exclusionModalOpen && !selective && (
        <ExclusionPickerModal
          onClose={() => setExclusionModalOpen(false)}
          locked={exclusionsLocked}
          excludedTargets={model.excludedTargets}
          excludedApps={model.excludedApps}
          system={system}
          sites={model.customServices}
          catalogTargets={system
            ? [...new Set([...GAME_TARGETS, ...model.specificGroups.map(g => g.target)])].filter(t => systemExclusions(new Set([t]), false, model.customServices).length)
            : model.specificGroups.map(g => g.target)}
          onToggleTarget={model.toggleExcludedTarget}
          onToggleApp={model.toggleExcludedApp}
          onClearAll={model.clearExclusions}
        />
      )}
    </Panel>
  );
}
