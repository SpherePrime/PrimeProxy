import { useState } from "react";
import { filesBridge } from "../../electronBridge";
import { IconApp, IconClose, IconFolder, IconGlobe, IconPlus, IconTrash } from "../Icons";
import { CustomService, addCustomService, removeCustomService, updateCustomService } from "./customServices";
import "../../styles/components/settings.css";

interface CustomServiceModalProps {
  isOpen: boolean;
  onClose: () => void;
  service?: CustomService | null;
  onSaved: () => void;
}

export function CustomServiceModal({ isOpen, onClose, service, onSaved }: CustomServiceModalProps) {
  const [kind, setKind] = useState<"site" | "app">(service?.kind || "site");
  const [name, setName] = useState(service?.name || "");
  const [domainsText, setDomainsText] = useState((service?.domains || []).join("\n"));
  const [exePath, setExePath] = useState(service?.exePath || "");
  const [processesText, setProcessesText] = useState((service?.processes || []).join(", "));
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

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
      console.error("Failed to pick exe:", e);
    }
  };

  const handleSave = () => {
    if (!name.trim()) {
      setError(kind === "app" ? "Укажите название программы или игры" : "Укажите название сервиса или сайта");
      return;
    }

    const domains = domainsText
      .split(/[\n,;]+/)
      .map((d) => d.trim())
      .filter(Boolean);

    const processes = processesText
      .split(/[\n,;]+/)
      .map((p) => p.trim())
      .filter(Boolean);

    if (kind === "site" && domains.length === 0) {
      setError("Укажите хотя бы один домен (например, site.com)");
      return;
    }

    if (kind === "app" && processes.length === 0 && !exePath) {
      setError("Укажите имя процесса (например, telegram.exe) или выберите .exe файл");
      return;
    }

    if (service) {
      updateCustomService(service.id, name, domains, kind, exePath, processes);
    } else {
      addCustomService(name, domains, kind, exePath, processes);
    }
    onSaved();
    onClose();
  };

  const handleDelete = () => {
    if (service) {
      removeCustomService(service.id);
      onSaved();
      onClose();
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true">
      <div className="modal-dialog" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 500 }}>
        <div className="modal-header">
          <div className="modal-title-group">
            {kind === "app" ? <IconApp size={20} className="modal-icon" /> : <IconGlobe size={20} className="modal-icon" />}
            <h2 className="modal-title">
              {service ? "Редактировать" : "Добавить"}{" "}
              {kind === "app" ? "приложение или игру" : "свой сервис или сайт"}
            </h2>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Закрыть">
            <IconClose size={18} />
          </button>
        </div>

        <div className="modal-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {error && <div className="notice notice--error">{error}</div>}

          {/* Переключатель типа: Сайт или Приложение */}
          <div style={{ display: "flex", gap: 8, background: "rgba(255, 255, 255, 0.04)", padding: 4, borderRadius: 8 }}>
            <button
              type="button"
              className={`btn btn--sm ${kind === "site" ? "btn--accent" : "btn--ghost"}`}
              style={{ flex: 1 }}
              onClick={() => {
                setKind("site");
                setError(null);
              }}
            >
              <IconGlobe size={14} />
              <span>Сайт / Домены</span>
            </button>
            <button
              type="button"
              className={`btn btn--sm ${kind === "app" ? "btn--accent" : "btn--ghost"}`}
              style={{ flex: 1 }}
              onClick={() => {
                setKind("app");
                setError(null);
              }}
            >
              <IconApp size={14} />
              <span>Приложение / Игра (.exe)</span>
            </button>
          </div>

          <div className="field">
            <label className="field__label">
              {kind === "app" ? "Название приложения или игры" : "Название сервиса или сайта"}
            </label>
            <input
              type="text"
              className="input"
              placeholder={kind === "app" ? "Например: Telegram, Steam, CS2" : "Например: YouTube, RuTracker, Мой сайт"}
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
                <label className="field__label">Исполняемый файл (.exe)</label>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    type="text"
                    className="input"
                    placeholder="C:\Program Files\App\app.exe или имя файла"
                    value={exePath}
                    onChange={(e) => setExePath(e.target.value)}
                    style={{ flex: 1 }}
                  />
                  <button type="button" className="btn btn--outline btn--sm" onClick={handlePickExe}>
                    <IconFolder size={14} />
                    <span>Обзор…</span>
                  </button>
                </div>
              </div>

              <div className="field">
                <label className="field__label">Имена процессов (через запятую)</label>
                <input
                  type="text"
                  className="input"
                  placeholder="telegram.exe, telegram_updater.exe"
                  value={processesText}
                  onChange={(e) => setProcessesText(e.target.value)}
                />
                <span className="field__hint">
                  PrimeBypass перехватывает весь исходящий сетевой трафик этих процессов для обхода блокировок.
                </span>
              </div>
            </>
          )}

          <div className="field">
            <label className="field__label">
              {kind === "app" ? "Домены и адреса серверов (опционально)" : "Домены и адреса (через запятую или с новой строки)"}
            </label>
            <textarea
              className="input"
              rows={3}
              placeholder={
                kind === "app"
                  ? "api.telegram.org, t.me (если программа ходит по доменам)"
                  : "rutracker.org, rutracker.net, api.rutracker.cc"
              }
              value={domainsText}
              onChange={(e) => {
                setDomainsText(e.target.value);
                setError(null);
              }}
              style={{ resize: "vertical", fontFamily: "var(--font-mono)", fontSize: 12 }}
            />
            <span className="field__hint">
              В автоматическом режиме доступность этих адресов будет регулярно проверяться раз в час.
            </span>
          </div>
        </div>

        <div className="modal-footer" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            {service && (
              <button
                type="button"
                className="btn btn--danger btn--sm"
                onClick={handleDelete}
                title="Удалить пользовательский сервис"
              >
                <IconTrash size={14} />
                <span>Удалить</span>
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
    </div>
  );
}
