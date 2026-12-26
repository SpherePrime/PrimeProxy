import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { fetchRunningApps, RunningAppInfo } from "../../api";
import { filesBridge } from "../../electronBridge";
import { IconApp, IconClose, IconFolder, IconGlobe, IconPlus, IconRefresh, IconTrash } from "../Icons";
import { CustomService, addCustomService, removeCustomService, updateCustomService } from "./customServices";
import "../../styles/components/settings.css";

interface CustomServiceModalProps {
  isOpen: boolean;
  onClose: () => void;
  service?: CustomService | null;
  auto: boolean;
}

export function CustomServiceModal({ isOpen, onClose, service, auto }: CustomServiceModalProps) {
  const [kind, setKind] = useState<"site" | "app">(service?.kind || "site");
  const [name, setName] = useState(service?.name || "");
  const [domainsText, setDomainsText] = useState((service?.domains || []).join("\n"));
  const [exePath, setExePath] = useState(service?.exePath || "");
  const [processesText, setProcessesText] = useState((service?.processes || []).join(", "));
  const [error, setError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [showRunningPicker, setShowRunningPicker] = useState(false);
  const [runningApps, setRunningApps] = useState<RunningAppInfo[]>([]);
  const [loadingRunning, setLoadingRunning] = useState(false);
  const [runningError, setRunningError] = useState<string | null>(null);

  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (!isOpen) return;
    const modal = dialog.current!;
    modal.showModal();
    modal.querySelector<HTMLInputElement>("#site-title")?.focus();
    setConfirmDelete(false);
    setKind(service?.kind || "site");
    setName(service?.name || "");
    setDomainsText((service?.domains || []).join("\n"));
    setExePath(service?.exePath || "");
    setProcessesText((service?.processes || []).join(", "));
    setError(null);
    setShowRunningPicker(false);
    setRunningError(null);
    return () => modal.close();
  }, [isOpen, service]);

  if (!isOpen) return null;

  const loadRunningApps = async () => {
    setLoadingRunning(true);
    setRunningError(null);
    try {
      const list = await fetchRunningApps();
      setRunningApps(list);
    } catch {
      setRunningError("Не удалось загрузить список запущенных приложений.");
    } finally {
      setLoadingRunning(false);
    }
  };

  const handleToggleRunningPicker = () => {
    const next = !showRunningPicker;
    setShowRunningPicker(next);
    if (next) {
      void loadRunningApps();
    }
  };

  const handleSelectRunningApp = (app: RunningAppInfo) => {
    const cleanExe = app.name.replace(/\.exe$/i, "");
    const suggestedName = cleanExe.charAt(0).toUpperCase() + cleanExe.slice(1);
    setName(suggestedName);
    setProcessesText(app.name);
    setShowRunningPicker(false);
    setError(null);
  };

  const handlePickExe = async () => {
    try {
      const fb = filesBridge();
      if (!fb) return;
      const file = await fb.pick({
        title: "Выберите исполняемый файл приложения или игры (.exe)",
        filters: [{ name: "Программы (*.exe)", extensions: ["exe"] }],
      });
      if (file) {
        setExePath(file);
        const fileName = file.replace(/^.*[\\/]/, "");
        if (!name.trim()) {
          const appName = fileName.replace(/\.exe$/i, "");
          setName(appName.charAt(0).toUpperCase() + appName.slice(1));
        }
        if (!processesText.trim()) {
          setProcessesText(fileName);
        }
      }
    } catch (e) {
      setError(`Не удалось выбрать файл: ${(e as Error).message}`);
    }
  };

  const handleSave = () => {
    const domains = domainsText
      .split(/[\n,;]+/)
      .map((d) => d.trim())
      .filter(Boolean);

    const processes = processesText
      .split(/[\n,;]+/)
      .map((p) => p.trim())
      .filter(Boolean);

    if (domains.length === 0) {
      setError("Укажите хотя бы один домен (например, site.com)");
      return;
    }

    if (kind === "app" && processes.length === 0 && !exePath) {
      setError("Укажите имя процесса (например, telegram.exe) или выберите .exe файл");
      return;
    }

    try {
      if (service) updateCustomService(service.id, name, domains, kind, exePath, processes);
      else addCustomService(name, domains, kind, exePath, processes);
      onClose();
    } catch (error) {
      setError((error as Error).message);
    }
  };

  const handleDelete = () => {
    if (!service) return;
    if (!confirmDelete) return setConfirmDelete(true);
    try {
      removeCustomService(service.id);
      onClose();
    } catch (error) {
      setError((error as Error).message);
    }
  };

  return createPortal(
    <dialog ref={dialog} className="modal-backdrop" onClick={onClose} onCancel={onClose} aria-labelledby="site-modal-title">
      <div className="modal-dialog" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 500 }}>
        <div className="modal-header">
          <div className="modal-title-group">
            {kind === "app" ? <IconApp size={20} className="modal-icon" /> : <IconGlobe size={20} className="modal-icon" />}
            <h2 className="modal-title" id="site-modal-title">
              {service ? "Редактировать" : "Добавить"}{" "}
              {kind === "app" ? "домены приложения" : "сайт"}
            </h2>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Закрыть">
            <IconClose size={18} />
          </button>
        </div>

        {error && <div role="alert" className="notice notice--error" style={{ overflowWrap: "anywhere", maxHeight: "20vh", overflowY: "auto" }}>{error}</div>}
        <div className="modal-body" onChange={() => { setConfirmDelete(false); setError(null); }} style={{ gap: 14 }}>

          <div className="segmented">
            <button
              type="button"
              className={`segmented__item ${kind === "site" ? "is-active" : ""}`}
              style={{ flex: 1 }}
              onClick={() => {
                setKind("site");
                setError(null);
              }}
            >
              <IconGlobe size={14} />
              <span>Сайт</span>
            </button>
            <button
              type="button"
              className={`segmented__item ${kind === "app" ? "is-active" : ""}`}
              style={{ flex: 1 }}
              onClick={() => {
                setKind("app");
                setError(null);
              }}
            >
              <IconApp size={14} />
              <span>Приложение</span>
            </button>
          </div>

          <div className="field">
            <label className="field__label" htmlFor="site-title">Название · необязательно</label>
            <input id="site-title" maxLength={80}
              type="text"
              className="input"
              placeholder="По умолчанию — первый домен"
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                setError(null);
              }}
            />
          </div>

          {kind === "app" && (
            <>
              <div className="field">
                <label className="field__label" htmlFor="site-exe">Исполняемый файл (.exe)</label>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input id="site-exe"
                    type="text"
                    className="input"
                    placeholder="C:\Program Files\App\app.exe или имя файла"
                    value={exePath}
                    onChange={(e) => setExePath(e.target.value)}
                    style={{ flex: "1 1 180px" }}
                  />
                  <button type="button" className="btn btn--outline btn--sm" onClick={handlePickExe}>
                    <IconFolder size={14} />
                    <span>Обзор…</span>
                  </button>
                  <button
                    type="button"
                    className={`btn btn--sm ${showRunningPicker ? "btn--accent" : "btn--outline"}`}
                    onClick={handleToggleRunningPicker}
                    aria-expanded={showRunningPicker}
                  >
                    <IconApp size={14} />
                    <span>Выбрать из запущенных</span>
                  </button>
                </div>

                {showRunningPicker && (
                  <div className="running-picker">
                    <div className="running-picker__head">
                      <span>Запущенные приложения и игры</span>
                      <button
                        type="button"
                        className="btn btn--ghost btn--xs"
                        onClick={() => void loadRunningApps()}
                        disabled={loadingRunning}
                        title="Обновить список"
                      >
                        <IconRefresh size={12} />
                        <span>Обновить</span>
                      </button>
                    </div>
                    {runningError && (
                      <div className="notice notice--warn" style={{ padding: "8px 10px", fontSize: 12 }}>
                        {runningError}
                      </div>
                    )}
                    {loadingRunning ? (
                      <div className="running-picker__empty">Загружаю процессы…</div>
                    ) : runningApps.length === 0 ? (
                      <div className="running-picker__empty">Запущенные приложения не найдены.</div>
                    ) : (
                      <div className="running-picker__list">
                        {runningApps.map((app) => (
                          <button
                            key={`${app.name}-${app.pid}`}
                            type="button"
                            className="running-picker__item"
                            onClick={() => handleSelectRunningApp(app)}
                          >
                            <span className="running-picker__name mono">{app.name}</span>
                            {app.title && <span className="running-picker__title">{app.title}</span>}
                            {app.is_game && <span className="chip chip--accent chip--xs">Игра</span>}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>

              <div className="field">
                <label className="field__label" htmlFor="site-processes">Имена процессов (через запятую)</label>
                <input id="site-processes"
                  type="text"
                  className="input"
                  placeholder="telegram.exe, telegram_updater.exe"
                  value={processesText}
                  onChange={(e) => setProcessesText(e.target.value)}
                />
                <span className="site-note">
                  Процессы сохраняются для справки. Обход работает по доменам, а не по файлу .exe.
                </span>
              </div>
            </>
          )}

          <div className="field">
            <label className="field__label" htmlFor="site-domains">Домены или ссылки</label>
            <textarea id="site-domains"
              className="textarea"
              rows={3}
              placeholder="example.com, https://cdn.example.net/video"
              value={domainsText}
              onChange={(e) => {
                setDomainsText(e.target.value);
                setError(null);
              }}
              style={{ minHeight: 78 }}
            />
            <span className="site-note">
              Через запятую или с новой строки. Путь и параметры ссылки не сохраняются.
              {auto ? " Автоподбор проверит домены при следующей проверке." : " Стратегию можно сменить в «Моих сайтах»."}
            </span>
          </div>
        </div>

        <div className="modal-footer" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            {service && (
              <button
                type="button"
                className="btn btn--danger btn--sm"
                onBlur={() => setConfirmDelete(false)}
                onClick={handleDelete}
                title="Удалить пользовательский сервис"
              >
                <IconTrash size={14} />
                <span>{confirmDelete ? "Точно удалить?" : "Удалить"}</span>
              </button>
            )}
          </div>

          <div style={{ display: "flex", gap: 10 }}>
            <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>
              Отмена
            </button>
            <button type="button" className="btn btn--accent btn--sm" onClick={handleSave}>
              <IconPlus size={14} />
              <span>{service ? "Сохранить" : "Добавить"}</span>
            </button>
          </div>
        </div>
      </div>
    </dialog>,
    document.body,
  );
}
