import { useState } from "react";
import { IconBolt, IconClock, IconGlobe, IconPlus, IconShieldCheck } from "../Icons";
import { EmptyState } from "../ui/EmptyState";
import { Notice } from "../ui/Notice";
import { Panel } from "../ui/Panel";
import { SearchBox } from "../ui/SearchBox";
import { Segmented } from "../ui/Segmented";
import { CustomService } from "./customServices";
import { CustomServiceModal } from "./CustomServiceModal";
import { categorizeProfiles, isEnabled, ProfileMode } from "./presetCatalog";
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
}: {
  model: BypassModel;
  onAddCustom: () => void;
}) {
  const locked = model.running || model.busy || model.autoRunning;
  const blockedTargets = model.specificGroups.filter((g) => isEnabled(g.target, model.enabledMap));

  return (
    <div className="auto-smart">
      <div className="auto-smart__main">
        <span className="auto-smart__icon" aria-hidden="true">
          <IconBolt size={24} />
        </span>
        <div className="auto-smart__body">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
            <h3 className="auto-smart__title">Умный автоматический режим</h3>
            <button
              type="button"
              className="btn btn--outline btn--xs"
              onClick={onAddCustom}
              title="Добавить свой сайт или сервис в автопроверку и обход"
            >
              <IconPlus size={12} />
              <span>Добавить свой сайт</span>
            </button>
          </div>
          <p className="auto-smart__desc">
            Движок автономно отслеживает блокировки каждый час. При недоступности сервиса автоматически находит и ставит лучший профиль обхода из Топ-5 с наименьшим пингом и оптимальный чистый DNS. Работающие напрямую сервисы пропускаются без лишнего вмешательства.
          </p>

          <div className="auto-smart__stats">
            <span className="chip chip--accent chip--sm">
              🛡 Защищено: {model.autoBlockedCount} заблокированных
            </span>
            <span className="chip chip--mute chip--sm">
              🌐 Напрямую: {model.autoDirectCount} сервисов
            </span>
            {model.warpFallbackTargets && model.warpFallbackTargets.length > 0 && (
              <span
                className="chip chip--sm"
                style={{ borderColor: "rgba(238, 133, 12, 0.4)", color: "#EE850C", background: "rgba(238, 133, 12, 0.12)" }}
                title="Автоматический резервный туннель Cloudflare WARP для сервисов с жесткой блокировкой IP"
              >
                ⚡ WARP Резерв: {model.warpFallbackTargets.length}
              </span>
            )}
            <span className="chip chip--sm">
              ⏱ Автопроверка: каждые {model.checkIntervalMinutes} мин · Следующая через {formatCountdown(model.nextCheckSeconds)}
            </span>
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
              onClick={() => void model.runAutoPick()}
              disabled={locked || model.offline}
              title="Запустить диагностику всех сайтов и подобрать лучшие профили прямо сейчас"
            >
              {model.autoRunning ? <span className="spinner" /> : <IconBolt size={14} />}
              <span>
                {model.autoRunning
                  ? `Проверяю ${model.autoProgress.done}/${model.autoProgress.total}…`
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
  const locked = model.running || model.busy || model.autoRunning;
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
                <div key={group.target} style={{ position: "relative" }}>
                  <ProfileTile
                    group={group}
                    enabled={isEnabled(group.target, model.enabledMap)}
                    disabled={locked}
                    onToggle={model.toggleGroup}
                    top5={model.getTop5(group.target, group.presets)}
                    activePreset={model.chosenFor(group)}
                    onSelectPreset={model.selectPreset}
                    onFailover={model.triggerFailover}
                    dnsState={model.dnsMap[group.target]}
                    onSelectDns={model.selectDns}
                    onTestDns={model.testDns}
                    testingDns={model.testingDnsTarget === group.target}
                    isWarpFallback={model.warpFallbackTargets?.includes(group.target)}
                  />
                  {customMatch && (
                    <button
                      type="button"
                      className="btn btn--ghost btn--xs"
                      style={{ position: "absolute", top: 8, right: 60, fontSize: 10, padding: "1px 6px" }}
                      onClick={() => onEditCustom(customMatch)}
                      title="Редактировать домены своего сервиса"
                    >
                      изм.
                    </button>
                  )}
                </div>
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
        <Segmented<ProfileMode>
          label="Режим"
          value={model.effectiveMode}
          onChange={model.chooseProfileMode}
          options={[
            { value: "auto", label: "Авто-подбор (Умный)" },
            { value: "profiles", label: `Выборочно ${model.enabledTargets.length > 0 ? `(${model.enabledTargets.length})` : ""}`.trim(), disabled: model.running },
          ]}
        />
      }
    >
      <div className="notices">
        {model.autoNote && <Notice tone="ok">{model.autoNote}</Notice>}
      </div>

      {model.effectiveMode === "auto" ? (
        <AutoSmartCard model={model} onAddCustom={handleOpenAdd} />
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
    </Panel>
  );
}
