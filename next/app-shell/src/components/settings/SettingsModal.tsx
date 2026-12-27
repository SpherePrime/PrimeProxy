import { useEffect, useRef, useState } from "react";
import { fetchTgProxy, startTgProxy } from "../../api";
import { AppSettings, elevationBridge, requestAdmin, settingsBridge } from "../../electronBridge";
import { saveExcludeGames } from "../bypass/presetCatalog";
import { openProxyLink } from "../telegram/useTgProxy";
import { Notice } from "../ui/Notice";
import { IconApp, IconBolt, IconClose, IconInfo, IconPower, IconRefresh, IconSend, IconSettings, IconShield } from "../Icons";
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

  const disabled = saving || loading || Boolean(loadError);
  const toggleRow = (
    key: Exclude<keyof AppSettings, "checkIntervalMinutes" | "warpMode">,
    label: string,
    description: string,
  ) => (
    <label className="settings-row settings-toggle">
      <span className="settings-copy">
        <span className="settings-label">{label}</span>
        <span className="settings-desc">{description}</span>
      </span>
      <Switch
        disabled={disabled}
        on={Boolean(settings[key])}
        label={label}
        onToggle={() => void save({ [key]: !settings[key] })}
      />
    </label>
  );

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
    <dialog ref={dialog} className="modal-backdrop" onClick={onClose} aria-labelledby="settings-title"
      onCancel={(event) => { event.preventDefault(); onClose(); }}
      onKeyDown={(event) => { if (event.key === "Escape" && dialog.current?.querySelector(".dropdown.is-open")) event.preventDefault(); }}>
      <div className="modal-dialog settings-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div className="modal-title-group">
            <IconSettings size={36} className="modal-icon" />
            <h2 id="settings-title" className="modal-title">Настройки</h2>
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
          <section className="settings-section" aria-labelledby="settings-startup">
            <h3 id="settings-startup"><IconApp size={18} />Запуск приложения</h3>
            {toggleRow("autostart", "Автозапуск с Windows",
              "Запускать PrimeBypass при входе в систему через Планировщик заданий.")}
            {toggleRow("startMinimized", "Запуск без окна",
              "Только ядро и значок в трее. Включите автозапуск нужных сервисов. Для WARP окно останется свёрнутым.")}
          </section>

          <section className="settings-section" aria-labelledby="settings-bypass">
            <h3 id="settings-bypass"><IconShield size={18} />Обход и профили</h3>
            <div className="settings-row">
              <div className="settings-copy">
                <span className="settings-label">Интервал проверки</span>
                <span className="settings-desc">Как часто проверять сайты и подбирать профили.</span>
              </div>
              <Dropdown
                disabled={disabled}
                value={String(settings.checkIntervalMinutes || 60)}
                options={INTERVAL_OPTIONS}
                onChange={(v) => void save({ checkIntervalMinutes: Number(v) })}
                label="Интервал проверки"
                size="sm"
              />
            </div>
            {toggleRow("excludeGames", "Не трогать игры",
              "При запуске обхода исключать игровые сервисы. В режиме «Вся система» — домены Steam, Epic Games и других сервисов.")}
          </section>

          <section className="settings-section" aria-labelledby="settings-services">
            <h3 id="settings-services"><IconPower size={18} />Автозапуск сервисов</h3>
            {toggleRow("autoBypass", "Обход DPI",
              "Повторять последний успешный запуск. После смены профиля запустите обход один раз.")}
            {toggleRow("autoTelegram", "Прокси для Telegram", "Запускать встроенный MTProto-прокси.")}
            {toggleRow("autoWarp", "Cloudflare WARP", "Подключать туннель при запуске.")}
          </section>

          <section className="settings-section" aria-labelledby="settings-actions">
            <h3 id="settings-actions"><IconBolt size={18} />Быстрые действия</h3>
            <div className="settings-row">
              <div className="settings-copy">
                <span className="settings-label">Подключение Telegram</span>
                <span className="settings-desc">Добавить встроенный прокси по ссылке <code>tg://proxy</code>.</span>
              </div>
              <button
                type="button"
                className="btn btn--outline btn--sm"
                disabled={tgNotice?.tone === "hint"}
                onClick={() => void handleOpenTelegram()}
                title="Открыть добавление прокси прямо в приложении Telegram"
              >
                <IconSend size={14} />
                Открыть в Telegram
              </button>
              {tgNotice && <Notice tone={tgNotice.tone}>{tgNotice.message}</Notice>}
            </div>
            <div className="settings-row">
              <div className="settings-copy">
                <span className="settings-label">Обновления</span>
                <span className="settings-desc">Версия приложения: 0.1.0</span>
              </div>
              <button
                type="button"
                className="btn btn--outline btn--sm"
                onClick={() => void handleCheckUpdate()}
                disabled={checkingUpdate}
              >
                {checkingUpdate ? <span className="spinner" /> : <IconRefresh size={14} />}
                {checkingUpdate ? "Проверка…" : "Проверить обновления"}
              </button>
              {updateMessage && <Notice tone={updateMessage.ok ? "ok" : "error"}>{updateMessage.message}</Notice>}
            </div>
          </section>
        </div>

        <div className="modal-footer">
          {!loadError && !saveError && (
            <span className="settings-status" role="status">
              {loading || saving ? <span className="spinner" /> : <IconInfo size={15} />}
              {loading ? "Загружаем настройки…" : saving ? "Сохраняем…" : "Изменения сохраняются автоматически"}
            </span>
          )}
          <button type="button" className="btn btn--accent btn--sm" onClick={onClose}>
            Готово
          </button>
        </div>
      </div>
    </dialog>
  );
}
