import { useState } from "react";
import {
  IconBolt,
  IconClose,
  IconDownload,
  IconGamepad,
  IconPlus,
  IconShieldCheck,
  IconUpload,
} from "../Icons";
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
  onAddCustom,
  onOpenExclusions,
}: {
  model: BypassModel;
  onAddCustom: () => void;
  onOpenExclusions: () => void;
}) {
  const checkLocked = model.busy || model.autoRunning || model.offline;
  const blockedTargets = model.specificGroups.filter((g) => isEnabled(g.target, model.enabledMap));
  const hasExclusions = model.excludedTargets.length > 0 || model.excludedApps.length > 0;

  return (
    <div className="auto-smart">
      <div className="auto-smart__main">
        <span className="auto-smart__icon" aria-hidden="true">
          <IconBolt size={24} />
        </span>
        <div className="auto-smart__body">
          <div className="auto-smart__head">
            <h3 className="auto-smart__title">Умный автоматический режим</h3>
            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
              <button
                type="button"
                className="btn btn--outline btn--xs"
                onClick={onAddCustom}
                title="Добавить свой сайт или сервис в автопроверку и обход"
              >
                <IconPlus size={12} />
                <span>Добавить свой сайт</span>
              </button>
              <button
                type="button"
                className="btn btn--ghost btn--xs"
                onClick={exportCustomServicesJson}
                title="Экспортировать свои сайты и домены в JSON файл"
              >
                <IconDownload size={12} />
                <span>Экспорт</span>
              </button>
              <label
                className="btn btn--ghost btn--xs"
                title="Импортировать сайты и домены из JSON файла"
                style={{ cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "4px", margin: 0 }}
              >
                <IconUpload size={12} />
                <span>Импорт</span>
                <input
                  type="file"
                  accept=".json,application/json"
                  style={{ display: "none" }}
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) {
                      const reader = new FileReader();
                      reader.onload = () => {
                        const res = importCustomServicesJson(String(reader.result || ""));
                        if (res.ok) {
                          model.reloadCustomServices();
                        } else {
                          alert(`Ошибка импорта: ${res.error || "неизвестная ошибка"}`);
                        }
                      };
                      reader.readAsText(file);
                      e.target.value = "";
                    }
                  }}
                />
              </label>
            </div>
          </div>
          <p className="auto-smart__desc">
            Движок автоматически проверяет блокировки при запуске, переключении режима и нажатии «Включить», а также контролирует доступность каждые {model.checkIntervalMinutes} мин. Для заблокированных сервисов подбирается лучший безопасный профиль из Топ-5 с наименьшим пингом и оптимальный чистый DNS, а работающие напрямую сайты пропускаются.
          </p>

          <div className="auto-smart__stats">
            <span className="chip chip--accent chip--sm">
              🛡 Защищено: {model.autoBlockedCount} заблокированных
            </span>
            <span className="chip chip--mute chip--sm">
              🌐 Напрямую: {model.autoDirectCount} сервисов
            </span>
            {model.excludeGames && (
              <span
                className="chip chip--ok chip--sm"
                title="Настройка «Не трогать игры» включена в Настройках"
              >
                🛡 Игры исключены (Настройки)
              </span>
            )}
            {model.warpFallbackTargets && model.warpFallbackTargets.length > 0 && (
              <span
                className="chip chip--sm"
                style={{ borderColor: "rgba(238, 133, 12, 0.4)", color: "#EE850C", background: "rgba(238, 133, 12, 0.12)" }}
                title="Автоматический резервный туннель Cloudflare WARP (трафик + DoH DNS)"
              >
                ⚡ WARP Резерв ({model.warpFallbackTargets.length}): {model.warpFallbackTargets.join(", ")}
              </span>
            )}
            <span className="chip chip--sm">
              ⏱ Автопроверка: каждые {model.checkIntervalMinutes} мин · Следующая через {formatCountdown(model.nextCheckSeconds)}
            </span>
          </div>

          {model.autoNote && (
            <div className="auto-smart__note" role="status" aria-live="polite">
              <Notice tone="ok">{model.autoNote}</Notice>
            </div>
          )}

          <div className="auto-smart__option">
            <div className="auto-smart__option-text">
              <span className="auto-smart__option-label">
                Игровой фильтр (защита онлайн-игр)
              </span>
              <span className="auto-smart__option-desc">
                Полностью исключает онлайн-игры (Steam, Epic Games, Microsoft Store, Roblox, Valorant) и игровой трафик из обхода, сохраняя нулевой пинг и прямое соединение.
              </span>
            </div>
            <Switch
              on={model.excludeGames}
              label="Игровой фильтр (защита онлайн-игр)"
              onToggle={model.toggleExcludeGames}
              disabled={model.busy || model.autoRunning}
            />
          </div>

          <div className="auto-smart__option">
            <div className="auto-smart__option-text">
              <span className="auto-smart__option-label">
                Авто-WARP (трафик + DNS) для непробиваемых сервисов
              </span>
              <span className="auto-smart__option-desc">
                Если ни один DPI-конфиг не пробивает блокировку сервиса, автоматически включает Cloudflare WARP (warp+doh) точечно для него.
              </span>
            </div>
            <Switch
              on={model.autoWarpFallback}
              label="Авто-WARP (трафик + DNS) для непробиваемых сервисов"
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
                <span>Выбрать из запущенных / сервисы</span>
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

          {blockedTargets.length > 0 && (
            <div style={{ marginTop: 12, display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
              <span style={{ fontSize: 11.5, color: "var(--text-mute)", marginRight: 4 }}>
                Активная защита:
              </span>
              {blockedTargets.map((group) => {
                const activeItem = model.getTop5(group.target, group.presets)[0];
                return (
                  <span key={group.target} className="chip chip--sm chip--ok" title={`Лучший профиль: ${activeItem?.name || "Авто"}`}>
                    {group.target} {activeItem?.latencyMs ? `⚡ ${activeItem.latencyMs} мс` : ""}
                  </span>
                );
              })}
            </div>
          )}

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

function ProfileGrid({
  model,
  onAddCustom,
  onEditCustom,
}: {
  model: BypassModel;
  onAddCustom: () => void;
  onEditCustom: (service: CustomService) => void;
}) {
  const locked = model.running || model.busy || model.autoRunning || Boolean(model.benchmarkingTarget);
  const actionsLocked = model.busy || model.autoRunning || Boolean(model.benchmarkingTarget);
  const categories = categorizeProfiles(model.visibleProfiles);

  return (
    <div className="profiles-wrapper">
      <div className="profiles-toolbar">
        <SearchBox
          value={model.search}
          onChange={model.setSearch}
          placeholder="Найти сервис по названию или домену…"
          disabled={locked}
        />

        <div className="profiles-toolbar__actions">
          <button
            type="button"
            className="btn btn--outline btn--sm"
            onClick={onAddCustom}
            title="Добавить сайт с указанием собственных доменов"
          >
            <IconPlus size={14} />
            <span>Добавить свой сайт</span>
          </button>
          <button
            type="button"
            className="btn btn--ghost btn--sm"
            onClick={exportCustomServicesJson}
            title="Экспортировать свои сайты в JSON файл"
          >
            <IconDownload size={14} />
            <span>Экспорт</span>
          </button>
          <label
            className="btn btn--ghost btn--sm"
            title="Импортировать сайты из JSON файла"
            style={{ cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "4px", margin: 0 }}
          >
            <IconUpload size={14} />
            <span>Импорт</span>
            <input
              type="file"
              accept=".json,application/json"
              style={{ display: "none" }}
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) {
                  const reader = new FileReader();
                  reader.onload = () => {
                    const res = importCustomServicesJson(String(reader.result || ""));
                    if (res.ok) {
                      model.reloadCustomServices();
                    } else {
                      alert(`Ошибка импорта: ${res.error || "неизвестная ошибка"}`);
                    }
                  };
                  reader.readAsText(file);
                  e.target.value = "";
                }
              }}
            />
          </label>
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

      {categories.map((category) => (
        <section key={category.title} className="category">
          <h4 className="category__title">
            {category.title}
            <span>{category.groups.length}</span>
          </h4>
          <div className="grid grid--tiles">
            {category.groups.map((group) => {
              const customMatch = model.customServices?.find(
                (c) => c.name.toLowerCase() === group.target.toLowerCase(),
              );
              return (
                <ProfileTile
                  key={group.target}
                  group={group}
                  enabled={isEnabled(group.target, model.enabledMap)}
                  disabled={locked}
                  gameProtected={model.excludeGames && isGameTarget(group.target)}
                  actionsDisabled={actionsLocked}
                  onToggle={model.toggleGroup}
                  top5={model.getTop5(group.target, group.presets)}
                  activePreset={model.chosenFor(group)}
                  onSelectPreset={model.selectPreset}
                  onFailover={model.triggerFailover}
                  onBenchmarkTop5={model.benchmarkTop5}
                  benchmarking={model.benchmarkingTarget === group.target}
                  onEditCustom={customMatch ? () => onEditCustom(customMatch) : undefined}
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

  const handleSaved = () => {
    model.reloadCustomServices?.();
  };

  return (
    <Panel
      title="Что обходить и разблокировать"
      note={
        model.effectiveMode === "auto"
          ? "Умный авто-режим: периодический мониторинг доступности, автоматический выбор лучшего профиля и чистый DNS для заблокированных ресурсов."
          : "Выборочный режим: точечный ручной выбор сервисов и профилей, остальной трафик идёт напрямую без задержек."
      }
      meta={
        <div className="profiles-panel__controls">
          <Segmented<ProfileMode>
            label="Режим"
            value={model.effectiveMode}
            onChange={model.chooseProfileMode}
            options={[
              { value: "auto", label: "Авто-подбор (Умный)" },
              {
                value: "profiles",
                label: `Выборочно ${model.enabledTargets.length > 0 ? `(${model.enabledTargets.length})` : ""}`.trim(),
                disabled: model.running,
              },
            ]}
          />
          <button
            type="button"
            className={`btn-game-filter ${model.excludeGames ? "is-active" : ""}`}
            onClick={model.toggleExcludeGames}
            title={
              model.excludeGames
                ? "Игровой фильтр активен: игры (Steam, Epic Games, Microsoft Store и др.) и игровой трафик полностью идут напрямую без задержек"
                : "Включить игровой фильтр: полностью исключить игры (Steam, Epic Games, Microsoft Store) и игровой трафик из обхода"
            }
          >
            <IconGamepad size={14} />
            <span>Игровой фильтр</span>
            <span className="btn-game-filter__badge">
              {model.excludeGames ? "ВКЛ" : "ВЫКЛ"}
            </span>
          </button>
        </div>
      }
    >
      {model.effectiveMode !== "auto" && model.autoNote && (
        <div className="notices">
          <Notice tone="ok">{model.autoNote}</Notice>
        </div>
      )}

      {model.effectiveMode === "auto" ? (
        <AutoSmartCard
          model={model}
          onAddCustom={handleOpenAdd}
          onOpenExclusions={() => setExclusionModalOpen(true)}
        />
      ) : model.presets.length === 0 ? (
        <EmptyState title="Каталог не загружен" loading={!model.pollError}>
          {model.pollError ? "Ядро недоступно — проверьте локальный API." : "Загружаю каталог ядра…"}
        </EmptyState>
      ) : (
        <ProfileGrid
          model={model}
          onAddCustom={handleOpenAdd}
          onEditCustom={handleOpenEdit}
        />
      )}

      <CustomServiceModal
        isOpen={modalOpen}
        onClose={() => setModalOpen(false)}
        service={editingService}
        onSaved={handleSaved}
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
