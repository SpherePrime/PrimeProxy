import { useState } from "react";
import { filesBridge } from "../../electronBridge";
import { IconApp, IconBolt, IconCheck, IconClose, IconCopy, IconExternal, IconGlobe, IconLayers, IconPlus, IconRefresh, IconShield } from "../Icons";
import { Notice } from "../ui/Notice";
import { PageHead } from "../ui/PageHead";
import { Panel } from "../ui/Panel";
import { PowerButton } from "../ui/PowerButton";
import { MetaGrid } from "../ui/MetaGrid";
import { useCloudflareWarp } from "./useCloudflareWarp";
import "../../styles/pages/cloudflare.css";

function formatUptime(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return `${h.toString().padStart(2, "0")}:${m.toString().padStart(2, "0")}:${s.toString().padStart(2, "0")}`;
}

export function CloudflarePage() {
  const model = useCloudflareWarp();
  const [copied, setCopied] = useState(false);
  const [newDomain, setNewDomain] = useState("");

  const status = model.status;
  const isConnected = Boolean(status?.connected);
  const currentMode = status?.mode || "proxy";
  const proxyPort = status?.proxyPort || 40000;
  const proxyAddress = `127.0.0.1:${proxyPort}`;

  const copyProxy = () => {
    void navigator.clipboard.writeText(proxyAddress);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleAddDomain = () => {
    if (!newDomain.trim()) return;
    model.addSplitDomain(newDomain.trim());
    setNewDomain("");
  };

  const handlePickExe = async () => {
    const fb = filesBridge();
    if (!fb) return;
    const file = await fb.pick({
      title: "Выберите исполняемый файл приложения для раздельного туннеля",
      filters: [{ name: "Программы (*.exe)", extensions: ["exe"] }],
    });
    if (file) {
      const fileName = file.replace(/^.*[\\/]/, "");
      if (fileName) model.addSplitDomain(fileName);
    }
  };

  const modeTitle =
    currentMode === "proxy"
      ? "SOCKS5 Прокси"
      : currentMode === "split"
        ? "Раздельный туннель"
        : currentMode === "warp"
          ? "Полный туннель"
          : "Шифрованный DNS";

  return (
    <div className="page">
      <PageHead
        eyebrow="Безопасность"
        title={
          <>
            Cloudflare <em>WARP</em>
          </>
        }
        lead="Быстрый, приватный и бесплатный туннель Cloudflare WARP с выбором режима прокси или полного туннелирования."
        actions={
          <span className={`chip ${isConnected ? "chip--ok" : "chip--mute"}`}>
            {isConnected ? `Подключено (${modeTitle})` : "Отключено"}
          </span>
        }
      />

      <div className="notices">
        {status && !status.installed && (
          <Notice
            tone="warn"
            actions={
              !model.installing && (
                <button
                  type="button"
                  className="btn btn--accent btn--xs"
                  onClick={() => void model.installWarp()}
                  disabled={model.installing}
                  style={{ whiteSpace: "nowrap" }}
                >
                  <IconBolt size={12} />
                  <span>Установить в 1 клик</span>
                </button>
              )
            }
          >
            {model.installing ? (
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                <span className="spinner spinner--sm" />
                <span>
                  {model.installProgress?.label || "Выполняется автоматическая установка Cloudflare WARP..."} ({model.installProgress?.percent || 0}%)
                </span>
              </span>
            ) : (
              <span>Служба Cloudflare WARP не обнаружена в Windows. Нажмите для автоматической установки:</span>
            )}
          </Notice>
        )}
        {model.error && <Notice tone="error">{model.error}</Notice>}
        {model.notice && <Notice tone="ok">{model.notice}</Notice>}
      </div>

      {/* Hero-блок управления */}
      <section className={`hero ${isConnected ? "is-on" : ""}`} aria-busy={model.busy}>
        <PowerButton
          on={isConnected}
          busy={model.busy}
          label={model.busy ? "подождите" : isConnected ? "отключить" : "подключить"}
          onClick={() => void model.toggle()}
        />

        <div className="hero__state">
          <span className="eyebrow">Cloudflare Edge Network</span>
          <h1 className="hero__word" aria-live="polite">
            {isConnected ? (
              <>
                WARP <em>активен</em>
              </>
            ) : (
              "WARP выключен"
            )}
          </h1>
          <p className="hero__note">
            {isConnected
              ? currentMode === "proxy"
                ? `Работает в режиме локального SOCKS5-прокси на ${proxyAddress}. Трафик идёт через дата-центры Cloudflare.`
                : "Весь трафик компьютера защищён и туннелируется через серверы Cloudflare."
              : "Нажмите кнопку для подключения. Можно выбрать режим прокси или полный туннель ниже."}
          </p>

          <MetaGrid
            className="hero__meta"
            items={[
              { label: "Режим", value: modeTitle },
              {
                label: "Задержка",
                value: model.latencyMs ? `${model.latencyMs} мс` : "замер...",
              },
              {
                label: "Дата-центр",
                value: status?.trace?.colo ? `Colo: ${status.trace.colo}` : "авто",
              },
              {
                label: "Аптайм",
                value: isConnected ? formatUptime(model.uptimeSeconds) : "—",
              },
            ]}
          />
        </div>
      </section>

      {/* Режимы работы */}
      <div className="layout">
        <div className="layout__main">
          <Panel
            title="Режим работы WARP"
            note="Выберите, как Cloudflare WARP обрабатывает ваш сетевой трафик."
          >
            <div className="warp-modes">
              {/* Режим 1: SOCKS5 Прокси */}
              <button
                type="button"
                className={`warp-mode-card ${currentMode === "proxy" ? "is-active" : ""}`}
                onClick={() => void model.setMode("proxy")}
                disabled={model.busy}
              >
                <div className="warp-mode-card__head">
                  <h4 className="warp-mode-card__title">SOCKS5 Прокси</h4>
                  {currentMode === "proxy" && <span className="chip chip--accent chip--xs">Выбран</span>}
                </div>
                <p className="warp-mode-card__desc">
                  Поднимает локальный SOCKS5 прокси на <code>{proxyAddress}</code>. Система не трогается, вы направляете только нужные программы.
                </p>
                <span className="chip chip--mute chip--sm warp-mode-card__badge">
                  Рекомендуется для выборочного обхода
                </span>
              </button>

              {/* Режим 2: Полный туннель WARP */}
              <button
                type="button"
                className={`warp-mode-card ${currentMode === "warp" ? "is-active" : ""}`}
                onClick={() => void model.setMode("warp")}
                disabled={model.busy}
              >
                <div className="warp-mode-card__head">
                  <h4 className="warp-mode-card__title">Полный туннель WARP</h4>
                  {currentMode === "warp" && <span className="chip chip--accent chip--xs">Выбран</span>}
                </div>
                <p className="warp-mode-card__desc">
                  Весь исходящий интернет-трафик системы направляется через защищённый туннель WireGuard к Cloudflare.
                </p>
                <span className="chip chip--mute chip--sm warp-mode-card__badge">
                  Глобальная защита
                </span>
              </button>

              {/* Режим 3: DoH */}
              <button
                type="button"
                className={`warp-mode-card ${currentMode === "doh" ? "is-active" : ""}`}
                onClick={() => void model.setMode("doh")}
                disabled={model.busy}
              >
                <div className="warp-mode-card__head">
                  <h4 className="warp-mode-card__title">Шифрованный DNS (DoH)</h4>
                  {currentMode === "doh" && <span className="chip chip--accent chip--xs">Выбран</span>}
                </div>
                <p className="warp-mode-card__desc">
                  Шифрует только запросы DNS через 1.1.1.1 (DNS over HTTPS). Основной трафик идёт напрямую.
                </p>
                <span className="chip chip--mute chip--sm warp-mode-card__badge">
                  Только DNS
                </span>
              </button>

              {/* Режим 4: Разделённое туннелирование */}
              <button
                type="button"
                className={`warp-mode-card ${currentMode === "split" ? "is-active" : ""}`}
                onClick={() => void model.setMode("split")}
                disabled={model.busy}
              >
                <div className="warp-mode-card__head">
                  <h4 className="warp-mode-card__title">Разделённый туннель</h4>
                  {currentMode === "split" && <span className="chip chip--accent chip--xs">Выбран</span>}
                </div>
                <p className="warp-mode-card__desc">
                  Туннелирует через WARP только указанные сервисы и сайты (или исключает их). Остальной трафик идёт напрямую.
                </p>
                <span className="chip chip--mute chip--sm warp-mode-card__badge">
                  Split Tunneling
                </span>
              </button>
            </div>

            {/* Настройки подключения для режима SOCKS5 Прокси */}
            {currentMode === "proxy" && (
              <div className="warp-proxy-settings">
                <div className="warp-proxy-settings__row">
                  <span>Параметры подключения SOCKS5 для браузеров и программ:</span>
                  <button type="button" className="btn btn--outline btn--xs" onClick={copyProxy}>
                    {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                    <span>{copied ? "Скопировано" : "Скопировать адрес"}</span>
                  </button>
                </div>
                <div className="warp-proxy-settings__row">
                  <span>Тип прокси: <strong>SOCKS5</strong></span>
                  <span>Хост: <code className="warp-proxy-settings__code">127.0.0.1</code></span>
                  <span>Порт: <code className="warp-proxy-settings__code">{proxyPort}</code></span>
                </div>
              </div>
            )}

            {/* Настройки разделённого туннелирования */}
            {currentMode === "split" && (
              <div className="warp-split-settings">
                <div className="warp-split-header">
                  <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <IconLayers size={14} />
                    <strong style={{ fontSize: "13px" }}>Список сайтов для раздельного туннеля</strong>
                  </div>
                  <div style={{ display: "flex", gap: "6px" }}>
                    <button
                      type="button"
                      className={`btn btn--xs ${model.splitMode === "include" ? "btn--accent" : "btn--ghost"}`}
                      onClick={() => model.changeSplitMode("include")}
                    >
                      Только эти (Include)
                    </button>
                    <button
                      type="button"
                      className={`btn btn--xs ${model.splitMode === "exclude" ? "btn--accent" : "btn--ghost"}`}
                      onClick={() => model.changeSplitMode("exclude")}
                    >
                      Все, кроме этих (Exclude)
                    </button>
                  </div>
                </div>

                <div className="warp-split-tags">
                  {model.splitDomains.map((d) => (
                    <span key={d} className="warp-split-tag">
                      <span>{d}</span>
                      <button
                        type="button"
                        className="warp-split-tag__remove"
                        onClick={() => model.removeSplitDomain(d)}
                        title="Удалить из списка"
                      >
                        <IconClose size={12} />
                      </button>
                    </span>
                  ))}
                </div>

                <div className="warp-split-input-row">
                  <input
                    type="text"
                    className="warp-split-input"
                    placeholder="Добавить домен или программу (например, youtube.com, telegram.exe)..."
                    value={newDomain}
                    onChange={(e) => setNewDomain(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") handleAddDomain();
                    }}
                  />
                  <button type="button" className="btn btn--outline btn--sm" onClick={handleAddDomain}>
                    <IconPlus size={14} />
                    <span>Добавить</span>
                  </button>
                  <button type="button" className="btn btn--outline btn--sm" onClick={handlePickExe} title="Выбрать исполняемый файл приложения (.exe)">
                    <IconApp size={14} />
                    <span>+ .exe</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn--accent btn--sm"
                    onClick={() => void model.syncSplitTunnel()}
                    disabled={model.busy}
                  >
                    <span>Применить</span>
                  </button>
                </div>

                <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center", marginTop: 4 }}>
                  <span style={{ fontSize: 11, color: "var(--text-mute)" }}>Быстрый выбор:</span>
                  {["youtube.com", "discord.com", "telegram.org", "Telegram.exe", "Discord.exe", "Steam.exe"].map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      className="chip chip--xs chip--mute"
                      style={{ cursor: "pointer", border: "1px solid var(--line)" }}
                      onClick={() => model.addSplitDomain(preset)}
                      title={`Добавить ${preset} в список`}
                    >
                      + {preset}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </Panel>

          {/* Диагностика сети */}
          <Panel
            title="Диагностика сети Cloudflare"
            note="Данные поступают напрямую от краевой сети Cloudflare CDN/Trace."
          >
            <div className="warp-trace-grid">
              <div className="warp-trace-item">
                <span className="warp-trace-item__label">Публичный IP</span>
                <span className="warp-trace-item__value">
                  {status?.trace?.ip || "Запрос к Cloudflare..."}
                </span>
              </div>
              <div className="warp-trace-item">
                <span className="warp-trace-item__label">Узел Cloudflare (Colo)</span>
                <span className="warp-trace-item__value">
                  {status?.trace?.colo || "Определение..."}
                </span>
              </div>
              <div className="warp-trace-item">
                <span className="warp-trace-item__label">Статус WARP на узле</span>
                <span className="warp-trace-item__value">
                  {status?.trace?.warp?.toLowerCase() === "on" ? "Включён (ON)" : "Прямое (OFF)"}
                </span>
              </div>
              <div className="warp-trace-item">
                <span className="warp-trace-item__label">Пинг до 1.1.1.1</span>
                <span className="warp-trace-item__value">
                  {model.latencyMs ? `${model.latencyMs} мс` : "измерение..."}
                </span>
              </div>
            </div>
          </Panel>
        </div>

        {/* Правая колонка: официальная служба Cloudflare WARP */}
        <aside className="layout__side layout__side--sticky">
          <Panel
            title="Служба Cloudflare WARP"
            note="Официальный клиент Cloudflare (1.1.1.1) для системного туннелирования."
          >
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                {status?.installed ? (
                  <span className="chip chip--ok">Служба WARP найдена</span>
                ) : (
                  <span className="chip chip--warn">Не установлена</span>
                )}
                <span className="chip chip--mute">CLI-мост</span>
              </div>

              {status?.installed ? (
                <p style={{ margin: 0, fontSize: "12.5px", color: "var(--text-dim)", lineHeight: 1.5 }}>
                  Управление системной службой Cloudflare WARP: автоматическое переключение полного WireGuard-туннеля, локального SOCKS5 на 127.0.0.1:40000, шифрованного DoH и раздельного туннелирования.
                </p>
              ) : (
                <>
                  <p style={{ margin: 0, fontSize: "12.5px", color: "var(--text-dim)", lineHeight: 1.5 }}>
                    Для системного WireGuard-туннеля требуется официальный клиент Cloudflare WARP (1.1.1.1).
                  </p>
                  <button
                    type="button"
                    className="btn btn--accent btn--sm"
                    onClick={() => void model.installWarp()}
                    disabled={model.installing}
                    title="Автоматически скачать и тихо установить Cloudflare WARP в Windows без лишних действий"
                  >
                    {model.installing ? <span className="spinner spinner--sm" /> : <IconBolt size={14} />}
                    <span>
                      {model.installing
                        ? model.installProgress?.label || "Установка WARP..."
                        : "Установить WARP в 1 клик"}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="btn btn--ghost btn--xs"
                    onClick={() => void model.openDownload()}
                    title="Открыть официальный сайт 1.1.1.1"
                  >
                    <IconExternal size={12} />
                    <span>Официальный сайт (1.1.1.1)</span>
                  </button>
                </>
              )}

              <div style={{ display: "flex", gap: "8px", marginTop: "4px" }}>
                <button
                  type="button"
                  className="btn btn--outline btn--sm"
                  onClick={() => void model.refresh()}
                  disabled={model.busy}
                  title="Обновить статус службы"
                >
                  <IconRefresh size={14} />
                  <span>Обновить статус</span>
                </button>
              </div>
            </div>
          </Panel>
        </aside>
      </div>
    </div>
  );
}
