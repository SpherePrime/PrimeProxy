import { useEffect, useState } from "react";
import { fetchTgProxy, startTgProxy } from "../../api";
import { AppSettings, filesBridge, settingsBridge } from "../../electronBridge";
import { saveExcludeGames } from "../bypass/presetCatalog";
import { IconCheck, IconClose, IconExternal, IconRefresh, IconSend, IconSettings } from "../Icons";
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
  const [updateMessage, setUpdateMessage] = useState<string | null>(null);
  const [tgNotice, setTgNotice] = useState<string | null>(null);

  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saveError, setSaveError] = useState("");
  useEffect(() => {
    if (!isOpen) return;
    let active = true;
    setLoading(true);
    setSaveError("");
    setUpdateMessage(null);
    settingsBridge().get().then((data) => {
      if (active) {
        setSettings(data);
        setLoading(false);
      }
    }).catch(() => {
      if (active) setSaveError("Не удалось прочитать настройки.");
    });
    return () => { active = false; };
  }, [isOpen]);

  if (!isOpen) return null;

  const save = async (patch: Partial<AppSettings>) => {
    if (saving || loading) return;
    setSaving(true);
    setSaveError("");
    try {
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
    setTgNotice("Подключаю Telegram к встроенному MTProto прокси…");
    try {
      let data = await fetchTgProxy();
      if (!data.running) {
        await startTgProxy(data.host || "127.0.0.1", data.port || 1443, data.front || "");
        data = await fetchTgProxy();
        if (!data.running) throw new Error(data.last_error || "Прокси Telegram не запустился.");
      }
      const fb = filesBridge();
      if (fb) {
        const result = await fb.open(data.link);
        if (!result.ok) throw new Error(result.error || "Не удалось открыть Telegram.");
      } else {
        window.open(data.link, "_blank");
      }
      setTgNotice("Ссылка прокси открыта в Telegram");
      setTimeout(() => setTgNotice(null), 3500);
    } catch (e) {
      console.error("Failed to open Telegram link:", e);
      setTgNotice(`Не удалось подключить Telegram: ${e instanceof Error ? e.message : String(e)}`);
      setTimeout(() => setTgNotice(null), 5000);
    }
  };

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    setUpdateMessage(null);
    try {
      const res = await settingsBridge().checkUpdates();
      setUpdateMessage(res.message || `Текущая версия ${res.currentVersion} актуальна.`);
    } catch (err) {
      setUpdateMessage("Не удалось связаться с сервером обновлений.");
    } finally {
      setCheckingUpdate(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-dialog" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
        <div className="modal-header">
          <div className="modal-title-group">
            <IconSettings size={20} className="modal-icon" />
            <h2 className="modal-title">Настройки</h2>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Закрыть">
            <IconClose size={18} />
          </button>
        </div>

        <div className="modal-body">
          {saveError && <div role="alert" className="update-notice">{saveError}</div>}
          <div className="settings-section">
            <h3 className="settings-section__title">Система и автозапуск</h3>

            <div className="setting-row">
              <div className="setting-info">
                <span className="setting-label">Автозапуск с Windows</span>
                <span className="setting-desc">
                  Запуск от имени администратора без всплывающего окна UAC (через Планировщик Windows)
                </span>
              </div>
              <Switch
                disabled={saving || loading}
                on={settings.autostart}
                label="Автозапуск с Windows"
                onToggle={() => void toggle("autostart")}
              />
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <span className="setting-label">Запускать свёрнутым</span>
                <span className="setting-desc">
                  При старте приложение сворачивается в системный трей без открытия главного окна
                </span>
              </div>
              <Switch
                disabled={saving || loading}
                on={settings.startMinimized}
                label="Запускать свёрнутым"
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
                  Автоматически активировать обход блокировок сразу при запуске приложения
                </span>
              </div>
              <Switch
                disabled={saving || loading}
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
                disabled={saving || loading}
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
                disabled={saving || loading}
                on={settings.autoWarp}
                label="Автозапуск Cloudflare WARP"
                onToggle={() => void toggle("autoWarp")}
              />
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <span className="setting-label">Не трогать игры</span>
                <span className="setting-desc">
                  При включении автоподбор пропускает игровые сервисы (Steam, Roblox, Epic Games, Riot/Valorant и др.) и избегает пресетов с широкими игровыми UDP-портами.
                </span>
              </div>
              <Switch
                disabled={saving || loading}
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
                  disabled={saving || loading}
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
                onClick={() => void handleOpenTelegram()}
                title="Открыть добавление прокси прямо в приложении Telegram"
              >
                <IconSend size={14} />
                <span>Открыть в Telegram</span>
              </button>
            </div>
            {tgNotice && (
              <div className="update-notice">
                <IconCheck size={14} />
                <span>{tgNotice}</span>
              </div>
            )}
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
            {updateMessage && (
              <div className="update-notice">
                <span>{updateMessage}</span>
              </div>
            )}
          </div>
        </div>

        <div className="modal-footer">
          <button type="button" className="btn btn--accent btn--sm" onClick={onClose}>
            Готово
          </button>
        </div>
      </div>
    </div>
  );
}
