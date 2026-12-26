import { useEffect, useRef, useState } from "react";
import { fetchTgProxy, startTgProxy } from "../../api";
import { AppSettings, elevationBridge, requestAdmin, settingsBridge } from "../../electronBridge";
import { saveExcludeGames } from "../bypass/presetCatalog";
import { openProxyLink } from "../telegram/useTgProxy";
import { Notice } from "../ui/Notice";
import { IconClose, IconRefresh, IconSend, IconSettings } from "../Icons";
import { Dropdown } from "../ui/Dropdown";
import { Switch } from "../ui/Switch";
import "../../styles/components/settings.css";

const INTERVAL_OPTIONS = [
  { value: "5", label: "5 минут", hint: "Частый мониторинг" },
  { value: "15", label: "15 минут", hint: "Быстрое реагирование" },
  { value: "30", label: "30 минут", hint: "Сбалансированный" },
  { value: "60", label: "1 час (рекомендуется)", hint: "Оптимально для большинства сетей" },
  { value: "120", label: "2 часа", hint: "Редкие замеры" },
  { value: "360", label: "6 часов", hint: "Минимальная нагрузка" },
  { value: "720", label: "12 часов", hint: "Два раза в сутки" },
  { value: "1440", label: "24 часа", hint: "Один раз в сутки" },
];

interface SettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export function SettingsModal({ isOpen, onClose }: SettingsModalProps) {
  const [settings, setSettings] = useState<AppSettings>({
    autostart: false,
    startMinimized: false,
    autoBypass: false,
    autoTelegram: false,
    autoWarp: false,
    excludeGames: false,
    checkIntervalMinutes: 60,
  });
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const [updateMessage, setUpdateMessage] = useState<{ ok: boolean; message: string } | null>(null);
  const [tgNotice, setTgNotice] = useState<{ tone: "ok" | "error" | "hint"; message: string } | null>(null);

  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [saveError, setSaveError] = useState("");
  useEffect(() => {
    if (!isOpen) return;
    const opener = document.activeElement;
    const modal = dialog.current!;
    modal.showModal();
    return () => {
      modal.close();
      if (opener instanceof HTMLElement) opener.focus();
    };
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    let active = true;
    setLoadError("");
    setTgNotice(null);
    setLoading(true);
    setSaveError("");
    setUpdateMessage(null);
    settingsBridge().get().then((data) => {
      if (active) setSettings(data);
    }).catch((error) => {
      if (active) setLoadError(`Не удалось прочитать настройки: ${error.message}`);
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [isOpen, attempt]);

  if (!isOpen) return null;

  const save = async (patch: Partial<AppSettings>) => {
    if (saving || loading) return;
    setSaving(true);
    setSaveError("");
    try {
      const changesTask = patch.autostart !== undefined || (settings.autostart &&
        (patch.startMinimized !== undefined || patch.autoBypass !== undefined || patch.autoWarp !== undefined));
      if (changesTask && elevationBridge()?.restricted && !(await requestAdmin())) return;
      const result = await settingsBridge().save(patch);
      setSettings(result.settings);
      if (!result.ok) throw new Error(result.error || "Не удалось сохранить настройки.");
      if (patch.excludeGames !== undefined) saveExcludeGames(Boolean(result.settings.excludeGames));
      window.dispatchEvent(new CustomEvent("pp:settings-changed", { detail: patch }));
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Не удалось сохранить настройки.");
    } finally {
      setSaving(false);
    }
  };

  const toggle = (key: keyof AppSettings) => save({ [key]: !settings[key] });

  const handleOpenTelegram = async () => {
    setTgNotice({ tone: "hint", message: "Открываю Telegram…" });
    try {
      const data = await fetchTgProxy();
      const proxy = data.running ? data : await startTgProxy(data.host, data.port, data.domain || "");
      await openProxyLink(proxy.link);
      setTgNotice({ tone: "ok", message: "Подтвердите подключение в Telegram." });
    } catch (e) {
      setTgNotice({ tone: "error", message: `Не удалось подключить Telegram: ${e instanceof Error ? e.message : String(e)}` });
    }
  };

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    setUpdateMessage(null);
    try {
      const res = await settingsBridge().checkUpdates();
      setUpdateMessage(res);
    } catch (err) {
      setUpdateMessage({ ok: false, message: "Не удалось связаться с сервером обновлений." });
    } finally {
      setCheckingUpdate(false);
    }
  };

  return (
    <dialog ref={dialog} className="modal-backdrop" onClick={onClose} aria-label="Настройки"
      onCancel={(event) => { event.preventDefault(); onClose(); }}
      onKeyDown={(event) => { if (event.key === "Escape" && dialog.current?.querySelector(".dropdown.is-open")) event.preventDefault(); }}>
      <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div className="modal-title-group">
            <IconSettings size={20} className="modal-icon" />
            <h2 className="modal-title">Настройки</h2>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Закрыть">
            <IconClose size={18} />
          </button>
        </div>

        {loadError && <Notice tone="error" actions={
          <button type="button" className="btn btn--ghost btn--sm" onClick={() => setAttempt((n) => n + 1)}>Повторить</button>
        }>{loadError}</Notice>}
        {saveError && <Notice tone="error">{saveError}</Notice>}
        <div className="modal-body" hidden={Boolean(loadError)}>
          <div className="settings-section">
            <h3 className="settings-section__title">Система и автозапуск</h3>

            <div className="setting-row">
              <div className="setting-info">
                <span className="setting-label">Автозапуск с Windows</span>
                <span className="setting-desc">
                  Запускать при входе в Windows через Планировщик заданий.
                </span>
              </div>
              <Switch
                disabled={saving || loading || Boolean(loadError)}
                on={settings.autostart}
                label="Автозапуск с Windows"
                onToggle={() => void toggle("autostart")}
              />
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <span className="setting-label">Запуск без окна</span>
                <span className="setting-desc">
                  Только трей и ядро. Включите автозапуск обхода или Telegram ниже. Для WARP нужен свёрнутый интерфейс.
                </span>
              </div>
              <Switch
                disabled={saving || loading || Boolean(loadError)}
                on={settings.startMinimized}
                label="Запуск без окна"
                onToggle={() => void toggle("startMinimized")}
              />
            </div>
          </div>

          <div className="settings-section">
            <h3 className="settings-section__title">Автоматизация и расписание</h3>

            <div className="setting-row">
              <div className="setting-info">
                <span className="setting-label">Автозапуск обхода DPI</span>
                <span className="setting-desc">
                  В фоне восстановится последний успешный запуск. После изменения профиля включите обход один раз.
                </span>
              </div>
              <Switch
                disabled={saving || loading || Boolean(loadError)}
                on={settings.autoBypass}
                label="Автозапуск обхода"
                onToggle={() => void toggle("autoBypass")}
              />
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <span className="setting-label">Автозапуск прокси для Telegram</span>
                <span className="setting-desc">
                  Поднимать встроенный MTProto-прокси для Telegram при старте программы
                </span>
              </div>
              <Switch
                disabled={saving || loading || Boolean(loadError)}
                on={settings.autoTelegram}
                label="Автозапуск прокси для Telegram"
                onToggle={() => void toggle("autoTelegram")}
              />
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <span className="setting-label">Автозапуск Cloudflare WARP</span>
                <span className="setting-desc">
                  Автоматически подключать туннель Cloudflare WARP при старте программы
                </span>
              </div>
              <Switch
                disabled={saving || loading || Boolean(loadError)}
                on={settings.autoWarp}
                label="Автозапуск Cloudflare WARP"
                onToggle={() => void toggle("autoWarp")}
              />
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <span className="setting-label">Не трогать игры</span>
                <span className="setting-desc">
                  Пропускать игровые сервисы. В режиме «Вся система» исключаются известные домены, включая Steam и Epic Games. Применяется при запуске обхода.
                </span>
              </div>
              <Switch
                disabled={saving || loading || Boolean(loadError)}
                on={Boolean(settings.excludeGames)}
                label="Не трогать игры"
                onToggle={() => void toggle("excludeGames")}
              />
            </div>

            <div className="setting-row setting-row--action">
              <div className="setting-info">
                <span className="setting-label">Интервал автопроверки и подбора профилей</span>
                <span className="setting-desc">
                  Периодичность фонового мониторинга доступности сайтов и переподбора лучшего профиля
                </span>
              </div>
              <div style={{ width: "210px" }}>
                <Dropdown
                  disabled={saving || loading || Boolean(loadError)}
                  value={String(settings.checkIntervalMinutes || 60)}
                  options={INTERVAL_OPTIONS}
                  onChange={(v) => void save({ checkIntervalMinutes: Number(v) })}
                  label="Интервал проверки"
                  size="sm"
                />
              </div>
            </div>

            <div className="setting-row setting-row--action">
              <div className="setting-info">
                <span className="setting-label">Быстрое подключение Telegram</span>
                <span className="setting-desc">
                  Открыть системную ссылку <code>tg://proxy</code> для мгновенного добавления встроенного прокси в Telegram
                </span>
              </div>
              <button
                type="button"
                className="btn btn--outline btn--sm"
                disabled={tgNotice?.tone === "hint"}
                onClick={() => void handleOpenTelegram()}
                title="Открыть добавление прокси прямо в приложении Telegram"
              >
                <IconSend size={14} />
                <span>Открыть в Telegram</span>
              </button>
            </div>
            {tgNotice && <Notice tone={tgNotice.tone}>{tgNotice.message}</Notice>}
          </div>

          <div className="settings-section">
            <h3 className="settings-section__title">Обновления</h3>
            <div className="setting-row setting-row--action">
              <div className="setting-info">
                <span className="setting-label">Проверка обновлений</span>
                <span className="setting-desc">Версия приложения: 0.1.0</span>
              </div>
              <button
                type="button"
                className="btn btn--outline btn--sm"
                onClick={() => void handleCheckUpdate()}
                disabled={checkingUpdate}
              >
                {checkingUpdate ? <span className="spinner" /> : <IconRefresh size={14} />}
                {checkingUpdate ? "Проверка…" : "Проверить обновление"}
              </button>
            </div>
            {updateMessage && <Notice tone={updateMessage.ok ? "ok" : "error"}>{updateMessage.message}</Notice>}
          </div>
        </div>

        <div className="modal-footer">
          <button type="button" className="btn btn--accent btn--sm" onClick={onClose}>
            Готово
          </button>
        </div>
      </div>
    </dialog>
  );
}
