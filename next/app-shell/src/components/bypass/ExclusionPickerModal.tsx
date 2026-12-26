import { useCallback, useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import {
  fetchInstalledGames,
  fetchRunningApps,
  InstalledGameInfo,
  RunningAppInfo,
} from "../../api";
import {
  IconApp,
  IconCheck,
  IconClose,
  IconGlobe,
  IconRefresh,
  IconSearch,
  IconShieldCheck,
  IconTrash,
} from "../Icons";
import type { CustomService } from "./customServices";
import { ExcludedApp, isGameTarget, mapExeToCatalogTarget } from "./presetCatalog";
import "../../styles/components/settings.css";

type PickerTab = "running" | "installed" | "catalog";

interface ExclusionPickerModalProps {
  isOpen: boolean;
  onClose: () => void;
  excludedTargets: string[];
  excludedApps: ExcludedApp[];
  system: boolean;
  sites: CustomService[];
  catalogTargets: string[];
  onToggleTarget: (target: string) => void;
  onToggleApp: (app: ExcludedApp) => void;
  onClearAll: () => void;
}

export function ExclusionPickerModal({
  isOpen,
  onClose,
  excludedTargets,
  excludedApps,
  system,
  sites,
  catalogTargets,
  onToggleTarget,
  onToggleApp,
  onClearAll,
}: ExclusionPickerModalProps) {
  const [tab, setTab] = useState<PickerTab>("running");
  const [query, setQuery] = useState("");
  const [gamesOnly, setGamesOnly] = useState(false);
  const [runningApps, setRunningApps] = useState<RunningAppInfo[]>([]);
  const [installedGames, setInstalledGames] = useState<InstalledGameInfo[]>([]);
  const [loadingRunning, setLoadingRunning] = useState(false);
  const [loadingInstalled, setLoadingInstalled] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadSystemLists = useCallback(async () => {
    setLoadError(null);
    setLoadingRunning(true);
    setLoadingInstalled(true);
    try {
      const [appsRes, gamesRes] = await Promise.allSettled([
        fetchRunningApps(),
        fetchInstalledGames(),
      ]);
      if (appsRes.status === "fulfilled") {
        setRunningApps(appsRes.value);
      } else {
        setLoadError("Не удалось получить список запущенных процессов от ядра.");
      }
      if (gamesRes.status === "fulfilled") {
        setInstalledGames(gamesRes.value);
      }
    } finally {
      setLoadingRunning(false);
      setLoadingInstalled(false);
    }
  }, []);

  useEffect(() => {
    if (!isOpen) return;
    setTab(system ? "catalog" : "running");
    setQuery("");
    void loadSystemLists();
  }, [isOpen, loadSystemLists, system]);

  const excludedAppNames = useMemo(
    () => new Set(excludedApps.map((app) => app.name.toLowerCase())),
    [excludedApps],
  );
  const excludedTargetSet = useMemo(() => new Set(excludedTargets), [excludedTargets]);

  const filteredRunning = useMemo(() => {
    const q = query.trim().toLowerCase();
    return runningApps.filter((app) => {
      if (gamesOnly && !app.is_game) return false;
      if (!q) return true;
      return (
        app.name.toLowerCase().includes(q) ||
        app.title.toLowerCase().includes(q)
      );
    });
  }, [runningApps, gamesOnly, query]);

  const filteredInstalled = useMemo(() => {
    const q = query.trim().toLowerCase();
    return installedGames.filter((game) => {
      if (!q) return true;
      return (
        game.name.toLowerCase().includes(q) ||
        game.exe_hint.toLowerCase().includes(q) ||
        game.source.toLowerCase().includes(q)
      );
    });
  }, [installedGames, query]);

  const filteredCatalog = useMemo(() => {
    const q = query.trim().toLowerCase();
    return catalogTargets.filter((target) => !q || target.toLowerCase().includes(q));
  }, [catalogTargets, query]);

  if (!isOpen) return null;

  const totalExcluded = excludedTargets.length + excludedApps.length;

  return createPortal(
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label="Исключения">
      <div
        className="modal-dialog exclusion-modal"
        onClick={(event) => event.stopPropagation()}
        style={{ maxWidth: 640 }}
      >
        <div className="modal-header">
          <div className="modal-title-group">
            <IconShieldCheck size={20} className="modal-icon" />
            <h2 className="modal-title">Исключения (не обходить)</h2>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Закрыть">
            <IconClose size={18} />
          </button>
        </div>

        <div className="modal-body" style={{ gap: 16 }}>
          <p className="exclusion-modal__lead">
            {system ? "Исключаются домены сервиса во всех приложениях, а не сам процесс. Для неизвестных приложений добавьте домены в «Мои сайты»." : "Автоподбор пропускает выбранные сервисы. Исключения процессов действуют в резервном туннеле WARP."}
          </p>

          <div className="exclusion-modal__tabs">
            <div className="segmented" role="tablist" aria-label="Источник исключений">
              <button
                type="button"
                role="tab"
                aria-selected={tab === "running"}
                className={`segmented__item ${tab === "running" ? "is-active" : ""}`}
                onClick={() => setTab("running")}
              >
                <span>Запущенные</span>
                <span className="segmented__count">{runningApps.length}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "installed"}
                className={`segmented__item ${tab === "installed" ? "is-active" : ""}`}
                onClick={() => setTab("installed")}
              >
                <span>Установленные игры</span>
                <span className="segmented__count">{installedGames.length}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === "catalog"}
                className={`segmented__item ${tab === "catalog" ? "is-active" : ""}`}
                onClick={() => setTab("catalog")}
              >
                <span>Сервисы каталога</span>
                <span className="segmented__count">{catalogTargets.length}</span>
              </button>
            </div>
          </div>

          <div className="exclusion-modal__toolbar">
            <label className="search" style={{ flex: "1 1 220px" }}>
              <IconSearch size={16} />
              <input
                type="text"
                className="input"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Процесс или сервис…"
                aria-label="Поиск исключений"
              />
              {query && (
                <button
                  type="button"
                  className="btn btn--ghost btn--icon"
                  onClick={() => setQuery("")}
                  aria-label="Очистить поиск"
                >
                  <IconClose size={14} />
                </button>
              )}
            </label>

            {tab === "running" && (
              <div className="exclusion-modal__filters">
                <button
                  type="button"
                  className={`btn btn--sm ${gamesOnly ? "btn--accent" : "btn--outline"}`}
                  onClick={() => setGamesOnly((prev) => !prev)}
                  aria-pressed={gamesOnly}
                >
                  <span>{gamesOnly ? "Только игры" : "Все процессы"}</span>
                </button>
                <button
                  type="button"
                  className="btn btn--outline btn--sm"
                  onClick={() => void loadSystemLists()}
                  disabled={loadingRunning}
                  title="Обновить список запущенных процессов"
                >
                  {loadingRunning ? <span className="spinner" /> : <IconRefresh size={14} />}
                  <span>Обновить</span>
                </button>
              </div>
            )}
          </div>

          {loadError && <div className="notice notice--warn">{loadError}</div>}

          <div className="exclusion-modal__list">
            {tab === "running" && (
              <>
                {loadingRunning && runningApps.length === 0 ? (
                  <div className="empty">Загружаю список запущенных игр и приложений…</div>
                ) : filteredRunning.length === 0 ? (
                  <div className="empty">
                    {runningApps.length === 0
                      ? "Нет запущенных пользовательских приложений."
                      : "По запросу ничего не найдено."}
                  </div>
                ) : (
                  filteredRunning.map((app) => {
                    const isExcluded = excludedAppNames.has(app.name.toLowerCase());
                    const mappedTarget = mapExeToCatalogTarget(app.name, sites);
                    return (
                      <div
                        key={`${app.name}-${app.pid}`}
                        className={`exclusion-item ${isExcluded ? "is-excluded" : ""}`}
                      >
                        <div className="exclusion-item__info">
                          <div className="exclusion-item__title">
                            <IconApp size={15} />
                            <span className="mono">{app.name}</span>
                            {app.is_game && <span className="chip chip--accent chip--xs">Игра</span>}
                            {mappedTarget && (
                              <span className="chip chip--mute chip--xs">→ {mappedTarget}</span>
                            )}
                          </div>
                          {app.title && (
                            <span className="exclusion-item__sub">{app.title}</span>
                          )}
                        </div>
                        <button
                          type="button"
                          className={`btn btn--xs ${isExcluded ? "btn--accent" : "btn--outline"}`}
                          disabled={system && !mappedTarget && !isExcluded}
                          onClick={() =>
                            onToggleApp({
                              name: app.name,
                              title: app.title || undefined,
                              is_game: app.is_game,
                            })
                          }
                        >
                          {isExcluded ? <IconCheck size={12} /> : null}
                          <span>{isExcluded ? "Исключён" : system && !mappedTarget ? "Нет доменов" : "Исключить"}</span>
                        </button>
                      </div>
                    );
                  })
                )}
              </>
            )}

            {tab === "installed" && (
              <>
                {loadingInstalled && installedGames.length === 0 ? (
                  <div className="empty">Сканирую установленные игры Steam и Epic Games…</div>
                ) : filteredInstalled.length === 0 ? (
                  <div className="empty">
                    {installedGames.length === 0
                      ? "Установленные игры Steam / Epic Games не найдены."
                      : "По запросу ничего не найдено."}
                  </div>
                ) : (
                  filteredInstalled.map((game) => {
                    const appName = game.exe_hint || game.name;
                    const mappedTarget = mapExeToCatalogTarget(appName, sites);
                    const isExcluded = excludedAppNames.has(appName.toLowerCase());
                    return (
                      <div
                        key={`${game.source}-${game.id}`}
                        className={`exclusion-item ${isExcluded ? "is-excluded" : ""}`}
                      >
                        <div className="exclusion-item__info">
                          <div className="exclusion-item__title">
                            <IconApp size={15} />
                            <span>{game.name}</span>
                            <span className="chip chip--mute chip--xs">
                              {game.source === "steam" ? "Steam" : "Epic Games"}
                            </span>
                          </div>
                          {game.exe_hint && (
                            <span className="exclusion-item__sub mono">{game.exe_hint}</span>
                          )}
                        </div>
                        <button
                          type="button"
                          className={`btn btn--xs ${isExcluded ? "btn--accent" : "btn--outline"}`}
                          disabled={system && !mappedTarget && !isExcluded}
                          onClick={() =>
                            onToggleApp({
                              name: appName,
                              title: game.name,
                              is_game: true,
                            })
                          }
                        >
                          {isExcluded ? <IconCheck size={12} /> : null}
                          <span>{isExcluded ? "Исключён" : system && !mappedTarget ? "Нет доменов" : "Исключить"}</span>
                        </button>
                      </div>
                    );
                  })
                )}
              </>
            )}

            {tab === "catalog" && (
              <>
                {filteredCatalog.length === 0 ? (
                  <div className="empty">Сервисы по запросу не найдены.</div>
                ) : (
                  filteredCatalog.map((target) => {
                    const isExcluded = excludedTargetSet.has(target);
                    const gameFlag = isGameTarget(target);
                    return (
                      <div
                        key={target}
                        className={`exclusion-item ${isExcluded ? "is-excluded" : ""}`}
                      >
                        <div className="exclusion-item__info">
                          <div className="exclusion-item__title">
                            <IconGlobe size={15} />
                            <span>{target}</span>
                            {gameFlag && <span className="chip chip--mute chip--xs">Игра</span>}
                          </div>
                        </div>
                        <button
                          type="button"
                          className={`btn btn--xs ${isExcluded ? "btn--accent" : "btn--outline"}`}
                          onClick={() => onToggleTarget(target)}
                        >
                          {isExcluded ? <IconCheck size={12} /> : null}
                          <span>{isExcluded ? "Исключён" : "Исключить"}</span>
                        </button>
                      </div>
                    );
                  })
                )}
              </>
            )}
          </div>
        </div>

        <div className="modal-footer" style={{ justifyContent: "space-between", alignItems: "center", gap: 12 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ fontSize: 12.5, color: "var(--text-dim)" }}>
              Исключено: {totalExcluded}
            </span>
            {totalExcluded > 0 && (
              <button
                type="button"
                className="btn btn--ghost btn--sm"
                onClick={onClearAll}
                title="Очистить все исключения"
              >
                <IconTrash size={14} />
                <span>Сбросить всё</span>
              </button>
            )}
          </div>
          <button type="button" className="btn btn--accent btn--sm" onClick={onClose}>
            Готово
          </button>
        </div>
      </div>
    </div>,
    document.body,
  );
}
