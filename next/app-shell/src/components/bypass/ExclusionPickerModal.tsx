import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { fetchInstalledGames, fetchRunningApps, InstalledGameInfo, RunningAppInfo } from "../../api";
import {
  IconApp,
  IconCheck,
  IconClose,
  IconGamepad,
  IconRefresh,
  IconShieldCheck,
  IconTrash,
} from "../Icons";
import { ServiceBadge } from "../ServiceBadge";
import { SearchBox } from "../ui/SearchBox";
import { Segmented } from "../ui/Segmented";
import type { CustomService } from "./customServices";
import { ExcludedApp, isGameTarget, mapExeToCatalogTarget, systemExclusions } from "./presetCatalog";
import "../../styles/components/settings.css";

type PickerTab = "catalog" | "running" | "installed" | "selected";

interface ExclusionPickerModalProps {
  onClose: () => void;
  locked: boolean;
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
  onClose,
  locked,
  excludedTargets,
  excludedApps,
  system,
  sites,
  catalogTargets,
  onToggleTarget,
  onToggleApp,
  onClearAll,
}: ExclusionPickerModalProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [tab, setTab] = useState<PickerTab>("catalog");
  const [query, setQuery] = useState("");
  const [gamesOnly, setGamesOnly] = useState(false);
  const [runningApps, setRunningApps] = useState<RunningAppInfo[]>([]);
  const [installedGames, setInstalledGames] = useState<InstalledGameInfo[]>([]);
  const [refresh, setRefresh] = useState(0);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");

  useLayoutEffect(() => {
    const modal = dialog.current!;
    modal.showModal();
    modal.querySelector<HTMLInputElement>(".search input")?.focus();
    return () => modal.close();
  }, []);

  useEffect(() => {
    if (tab !== "running" && tab !== "installed") return;
    let active = true;
    async function load() {
      setLoading(true);
      setLoadError("");
      try {
        if (tab === "running") {
          const apps = await fetchRunningApps();
          if (active) setRunningApps(apps);
        } else {
          const games = await fetchInstalledGames();
          if (active) setInstalledGames(games);
        }
      } catch {
        if (active) setLoadError(tab === "running"
          ? "Не удалось загрузить список процессов. Обновите список."
          : "Не удалось загрузить список игр. Обновите список.");
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => { active = false; };
  }, [tab, refresh]);

  const totalExcluded = excludedTargets.length + excludedApps.length;
  const selectedApps = new Set(excludedApps.map((app) => app.name.toLowerCase()));
  const selectedTargets = new Set(excludedTargets);
  const sourceTab = tab === "running" || tab === "installed";
  const q = query.trim().toLowerCase();
  const matches = (...values: string[]) => !q || values.some((value) => value.toLowerCase().includes(q));
  const domainsFor = (target: string) => systemExclusions(new Set([target]), false, sites);

  function serviceRow(target: string) {
    const domains = domainsFor(target);
    if (!matches(target, ...domains)) return null;
    const selected = selectedTargets.has(target);
    return (
      <button
        type="button"
        key={`service-${target}`}
        className="exclusion-item"
        aria-pressed={selected}
        disabled={locked}
        title={selected ? `Убрать из исключений: ${target}` : undefined}
        onClick={() => onToggleTarget(target)}
      >
        <ServiceBadge name={target} size={28} />
        <span className="exclusion-item__info">
          <span className="exclusion-item__title">{target}</span>
          {domains.length > 0 && <span className="exclusion-item__sub" title={domains.join(", ")}>{domains.join(", ")}</span>}
        </span>
        {isGameTarget(target) && <span className="chip chip--mute chip--sm">Игра</span>}
        <span className="exclusion-item__action">
          {selected && (tab === "selected" ? <IconClose size={14} /> : <IconCheck size={14} />)}
          {selected ? (tab === "selected" ? "Убрать" : "Исключён") : "Исключить"}
        </span>
      </button>
    );
  }

  function appRow(app: ExcludedApp, key: string, source?: string) {
    const target = mapExeToCatalogTarget(app.name, sites);
    if (!matches(app.name, app.title || "", target || "", source || "")) return null;
    const selected = Boolean(app.name) && selectedApps.has(app.name.toLowerCase());
    const missingDomains = system && (!target || !domainsFor(target).length);
    const unavailable = !app.name ? "Нет .exe" : missingDomains ? "Нет доменов" : "";
    const details = [source, source ? app.name : app.title, target && !missingDomains ? `→ ${target}` : null];
    if (!system && !target && app.name) details.push("Только WARP");
    if (selected && missingDomains) details.push("Нет доменов для системного режима");
    const description = details.filter(Boolean).join(" · ");
    return (
      <button
        type="button"
        key={`app-${key}`}
        className="exclusion-item"
        aria-pressed={selected}
        disabled={locked || !app.name || (!selected && missingDomains)}
        title={selected ? `Убрать из исключений: ${app.name}` : undefined}
        onClick={() => onToggleApp(app)}
      >
        {app.is_game ? <IconGamepad size={18} /> : <IconApp size={18} />}
        <span className="exclusion-item__info">
          <span className="exclusion-item__title">{source ? app.title : app.name}</span>
          {description && <span className="exclusion-item__sub" title={description}>{description}</span>}
        </span>
        <span className="exclusion-item__action">
          {selected && (tab === "selected" ? <IconClose size={14} /> : <IconCheck size={14} />)}
          {selected ? (tab === "selected" ? "Убрать" : "Исключён") : unavailable || "Исключить"}
        </span>
      </button>
    );
  }

  function rowsForTab() {
    switch (tab) {
      case "catalog": return catalogTargets.map(serviceRow);
      case "selected": return [
        ...excludedTargets.map(serviceRow),
        ...excludedApps.map((app) => appRow(app, app.name)),
      ];
      case "running": return runningApps
        .filter((app) => !gamesOnly || app.is_game)
        .map((app) => appRow({ name: app.name, title: app.title, is_game: app.is_game }, `${app.name}-${app.pid}`));
      case "installed": return installedGames.map((game) => appRow(
        { name: game.exe_hint.trim(), title: game.name, is_game: true },
        `${game.source}-${game.id}`,
        game.source === "steam" ? "Steam" : "Epic Games",
      ));
    }
  }

  const rows = rowsForTab().filter(Boolean);
  const empty = {
    catalog: "В каталоге пока нет доступных сервисов.",
    selected: "Список пуст. Выберите сервис или приложение в соседней вкладке.",
    running: gamesOnly ? "Запущенные игры не найдены." : "Нет запущенных пользовательских приложений.",
    installed: "Установленные игры Steam и Epic Games не найдены.",
  };

  return createPortal(
    <dialog ref={dialog} className="modal-backdrop" onClick={onClose} onCancel={onClose}
      aria-labelledby="exclusions-title" aria-describedby="exclusions-description">
      <div className="modal-dialog exclusion-modal" onClick={(event) => event.stopPropagation()}>
        <div className="modal-header">
          <div className="modal-title-group">
            <IconShieldCheck size={20} className="modal-icon" />
            <h2 className="modal-title" id="exclusions-title">Исключения</h2>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Закрыть">
            <IconClose size={18} />
          </button>
        </div>
        <div className="modal-body">
          <p className="exclusion-modal__lead" id="exclusions-description">
            {system
              ? "Без обхода пойдут домены сервиса во всех приложениях, а не сам процесс. Добавьте недостающие домены в «Мои сайты» в режиме «Выборочно»."
              : "Автоподбор пропустит выбранные сервисы и связанные с приложениями сайты. Отдельные процессы исключаются только в WARP."}
          </p>
          <Segmented<PickerTab>
            label="Источник исключений"
            value={tab}
            onChange={(value) => {
              setTab(value);
              setQuery("");
            }}
            options={[
              { value: "catalog", label: "Сервисы", count: catalogTargets.length },
              { value: "running", label: "Запущенные" },
              { value: "installed", label: "Установленные игры" },
              { value: "selected", label: "Выбранные", count: totalExcluded },
            ]}
          />
          <div className="exclusion-modal__toolbar">
            <SearchBox value={query} onChange={setQuery} placeholder={tab === "catalog" ? "Сервис или домен" : "Поиск исключений"} />
            {tab === "running" && (
              <button type="button" className={`btn btn--sm ${gamesOnly ? "btn--accent" : "btn--outline"}`}
                onClick={() => setGamesOnly(!gamesOnly)} aria-pressed={gamesOnly}>
                <IconGamepad size={16} /> Только игры
              </button>
            )}
            {sourceTab && (
              <button type="button" className="btn btn--outline btn--sm" onClick={() => setRefresh(refresh + 1)} disabled={loading}>
                <IconRefresh size={14} /> Обновить
              </button>
            )}
          </div>
          <div className="exclusion-modal__list" key={tab}>
            {sourceTab && loading ? (
              <div className="empty" role="status"><span className="spinner" />Загружаю список…</div>
            ) : sourceTab && loadError ? (
              <div className="notice notice--warn" role="alert">{loadError}</div>
            ) : rows.length ? rows : (
              <div className="empty" role="status">{q ? "По запросу ничего не найдено." : empty[tab]}</div>
            )}
          </div>
        </div>
        <div className="modal-footer">
          <span role="status">{locked ? "Изменения временно недоступны" : `В списке: ${totalExcluded}`}</span>
          {totalExcluded > 0 && (
            <button type="button" className="btn btn--ghost btn--sm" onClick={onClearAll} disabled={locked} title="Очистить все исключения">
              <IconTrash size={14} /> Сбросить всё
            </button>
          )}
          <button type="button" className="btn btn--accent btn--sm" onClick={onClose}>Готово</button>
        </div>
      </div>
    </dialog>,
    document.body,
  );
}
