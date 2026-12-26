import { useState } from "react";
import {
  IconBolt,
  IconCheck,
  IconClose,
  IconCopy,
  IconDownload,
  IconGamepad,
  IconPlus,
  IconRefresh,
  IconSearch,
  IconShield,
  IconStop,
} from "../Icons";
import type { AwgTunnelMode } from "./useCloudflareWarp";
import { MetaGrid } from "../ui/MetaGrid";
import { Notice } from "../ui/Notice";
import { PageHead } from "../ui/PageHead";
import { Panel } from "../ui/Panel";
import { PowerButton } from "../ui/PowerButton";
import { useCloudflareWarp } from "./useCloudflareWarp";
import "../../styles/pages/cloudflare.css";

function formatUptime(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return `${h.toString().padStart(2, "0")}:${m.toString().padStart(2, "0")}:${s.toString().padStart(2, "0")}`;
}

const QUICK_SERVICE_PRESETS = [
  { label: "Telegram", domain: "telegram.org" },
  { label: "Gemini", domain: "gemini.google.com" },
  { label: "Notion", domain: "notion.so" },
  { label: "ChatGPT", domain: "chatgpt.com" },
  { label: "Claude", domain: "claude.ai" },
  { label: "Instagram", domain: "instagram.com" },
  { label: "Twitter (X)", domain: "x.com" },
  { label: "Facebook", domain: "facebook.com" },
  { label: "LinkedIn", domain: "linkedin.com" },
];

interface BuiltinModeOption {
  id: AwgTunnelMode;
  title: string;
  desc: string;
  badge: string;
  tag?: string;
}

const BUILTIN_MODES: BuiltinModeOption[] = [
  {
    id: "split",
    title: "Раздельный туннель (по доменам)",
    desc: "Туннелирует только выбранные заблокированные ресурсы. Онлайн-игры (Steam, Epic Games), российские сайты и банковские сервисы идут напрямую без пинга и задержек.",
    badge: "Рекомендуется",
    tag: "Split Tunnel",
  },
  {
    id: "proxy",
    title: "Локальный SOCKS5 прокси",
    desc: "Поднимает локальный SOCKS5-прокси на 127.0.0.1:40000. Трафик ОС идёт напрямую — проксируются только выбранные программы и браузеры.",
    badge: "Порт 40000",
    tag: "SOCKS5",
  },
  {
    id: "full",
    title: "Полный системный туннель (TUN)",
    desc: "Весь исходящий интернет-трафик компьютера направляется через туннель Cloudflare WARP (кроме зоны .ru/.su).",
    badge: "Весь трафик",
    tag: "TUN",
  },
];

export function CloudflarePage() {
  const model = useCloudflareWarp();
  const [copied, setCopied] = useState(false);
  const [newDomain, setNewDomain] = useState("");
  const [configTab, setConfigTab] = useState<"amnezia" | "wireguard">("amnezia");
  const [copiedConf, setCopiedConf] = useState(false);
  const [configOpen, setConfigOpen] = useState(false);

  const status = model.status;
  const isConnected = Boolean(status?.connected);
  const isConnecting = Boolean(model.busy && !isConnected);
  const currentMode: AwgTunnelMode = model.awgMode;
  const proxyAddress = "127.0.0.1:40000";

  const copyProxy = () => {
    void navigator.clipboard.writeText(proxyAddress);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleAddDomain = () => {
    if (!newDomain.trim()) return;
    if (model.addSplitDomain(newDomain)) {
      setNewDomain("");
    }
  };

  const modeTitle =
    currentMode === "split"
      ? "Раздельный туннель"
      : currentMode === "proxy"
        ? "Локальный SOCKS5"
        : "Полный туннель";

  const heroNote = isConnected
    ? currentMode === "proxy"
      ? `Работает в режиме локального SOCKS5-прокси на ${proxyAddress}. Трафик ОС идёт напрямую — направляйте через прокси нужные браузеры и программы.`
      : currentMode === "split"
        ? "Раздельный туннель активен: только выбранные заблокированные ресурсы направляются через Cloudflare WARP. Игры и весь остальной трафик ПК идут напрямую без задержек."
        : "Весь исходящий интернет-трафик компьютера защищён и направляется через зашифрованный туннель Cloudflare WARP."
    : isConnecting
      ? "Устанавливается защищённое соединение с краевой сетью Cloudflare (AmneziaWG)…"
      : "Встроенный туннель Cloudflare WARP: работает сразу без установки сторонних программ. Нажмите кнопку для подключения.";

  const displayIp = model.awgTrace?.ip || status?.trace?.ip || "Запрос к Cloudflare...";
  const displayColo = model.awgTrace?.colo || status?.trace?.colo || "Определение...";
  const displayLatency = model.latencyMs != null ? `${model.latencyMs} мс` : "замер...";

  const activeConfigText = model.generatedConfig
    ? configTab === "amnezia"
      ? model.generatedConfig.amnezia_conf
      : model.generatedConfig.wireguard_conf
    : "";

  const handleGenerateConfig = async () => {
    setConfigOpen(true);
    await model.generateConfig();
  };

  const handleCopyConfig = () => {
    if (!activeConfigText) return;
    void navigator.clipboard.writeText(activeConfigText);
    setCopiedConf(true);
    setTimeout(() => setCopiedConf(false), 2000);
  };

  const handleDownloadConfig = () => {
    if (!activeConfigText) return;
    const filename =
      configTab === "amnezia"
        ? "primebypass-amnezia-warp.conf"
        : "primebypass-wireguard-warp.conf";
    const blob = new Blob([activeConfigText], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="page">
      <PageHead
        eyebrow="Безопасность и обход блокировок"
        title={
          <>
            Cloudflare <em>WARP (Встроенный)</em>
          </>
        }
        lead="Встроенный быстрый туннель Cloudflare WARP на базе протокола AmneziaWG: работает сразу без установки сторонних программ и служб, с защитой от блокировок и низким пингом."
        actions={
          <span
            className={`chip ${isConnected ? "chip--ok" : isConnecting ? "chip--warn" : "chip--mute"}`}
          >
            {isConnected
              ? `Подключено (${modeTitle})`
              : isConnecting
                ? `Подключение (${modeTitle})…`
                : "Отключено"}
          </span>
        }
      />

      <div className="notices">
        {model.error && <Notice tone="error">{model.error}</Notice>}
        {model.notice && <Notice tone="ok">{model.notice}</Notice>}
      </div>

      {/* Hero-блок управления */}
      <section
        className={`hero ${isConnected ? "is-on" : isConnecting ? "is-connecting" : ""}`}
        aria-busy={model.busy}
      >
        <PowerButton
          on={isConnected}
          busy={model.busy}
          label={
            model.busy
              ? "подождите"
              : isConnected
                ? "отключить"
                : isConnecting
                  ? "отменить"
                  : "подключить"
          }
          onClick={() => void model.toggle()}
        />

        <div className="hero__state">
          <span className="eyebrow">Cloudflare Edge Network (AmneziaWG)</span>
          <h1 className="hero__word" aria-live="polite">
            {isConnected ? (
              <>
                WARP <em>активен</em>
              </>
            ) : isConnecting ? (
              <>
                WARP <em>подключается…</em>
              </>
            ) : (
              "WARP выключен"
            )}
          </h1>
          <p className="hero__note">{heroNote}</p>

          <MetaGrid
            className="hero__meta"
            items={[
              { label: "Режим", value: modeTitle, tone: isConnected ? "tone-ok" : undefined },
              {
                label: "Узел",
                value: model.awgTunnel?.endpoint || model.selectedEndpoint || "Авто",
              },
              { label: "Дата-центр", value: isConnected ? displayColo : "—" },
              {
                label: "WARP",
                value: isConnected
                  ? (model.awgTrace?.warp || "ON").toUpperCase()
                  : "OFF",
                tone: isConnected ? "tone-ok" : "tone-mute",
              },
              {
                label: "Задержка",
                value: isConnected ? displayLatency : "—",
              },
              {
                label: "IP-адрес",
                value: isConnected ? displayIp : "—",
              },
              {
                label: "Игры",
                value: model.gameFilter ? "напрямую" : "в туннеле",
                tone: model.gameFilter ? "tone-ok" : undefined,
              },
              {
                label: "Время работы",
                value: isConnected ? formatUptime(model.uptimeSeconds) : "—",
              },
            ]}
          />
        </div>
      </section>

      <div className="layout">
        <div className="layout__main">
          {/* Режимы работы встроенного WARP */}
          <Panel
            title="Режим работы туннеля"
            note="Встроенный туннель не требует установки Cloudflare WARP в Windows и использует протокол AmneziaWG для защиты от блокировок."
          >
            <div className="warp-modes">
              {BUILTIN_MODES.map((item) => {
                const active = currentMode === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    data-warp-mode={item.id}
                    className={`warp-mode-card ${active ? "is-active" : ""}`}
                    onClick={() => model.setAwgMode(item.id)}
                    disabled={model.busy}
                  >
                    <div className="warp-mode-card__head">
                      <h4 className="warp-mode-card__title">{item.title}</h4>
                      {active && <span className="chip chip--accent chip--xs">Выбран</span>}
                    </div>
                    <p className="warp-mode-card__desc">{item.desc}</p>
                    <div style={{ display: "flex", gap: "6px", marginTop: "12px" }}>
                      <span className="chip chip--mute chip--sm">{item.badge}</span>
                      {item.tag && <span className="chip chip--sm">{item.tag}</span>}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Игровой режим (Game Filter) в WARP */}
            <div className={`warp-game-filter-card ${model.gameFilter ? "is-active" : ""}`}>
              <div className="warp-game-filter-info">
                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <IconGamepad size={18} />
                  <span className="warp-game-filter-title">
                    Игровой режим (Game Filter)
                  </span>
                  <span className={`chip chip--xs ${model.gameFilter ? "chip--ok" : "chip--mute"}`}>
                    {model.gameFilter ? "Защита игр активна" : "Обычный режим"}
                  </span>
                </div>
                <p className="warp-game-filter-desc">
                  Игры (Steam, Epic Games, Microsoft Store, Roblox, Valorant и др.) и игровой UDP-трафик полностью идут напрямую без перехвата туннелем WARP, гарантируя минимальный пинг и отсутствие дропов.
                </p>
              </div>
              <button
                type="button"
                className={`btn ${model.gameFilter ? "btn--accent" : "btn--outline"} btn--sm`}
                onClick={model.toggleGameFilter}
                disabled={model.busy}
                style={{ whiteSpace: "nowrap" }}
              >
                <IconGamepad size={14} />
                <span>{model.gameFilter ? "Игровой фильтр: ВКЛ" : "Включить игровой фильтр"}</span>
              </button>
            </div>

            {/* Настройки подключения для режима Локальный прокси */}
            {currentMode === "proxy" && (
              <div className="warp-proxy-settings">
                <div className="warp-proxy-settings__row">
                  <span>Параметры подключения SOCKS5 для браузеров и программ:</span>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span
                      className={`chip chip--xs ${
                        isConnected ? "chip--ok" : "chip--mute"
                      }`}
                    >
                      {isConnected ? "Прокси активен: 127.0.0.1:40000" : "Прокси остановлен"}
                    </span>
                    <button type="button" className="btn btn--outline btn--xs" onClick={copyProxy}>
                      {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                      <span>{copied ? "Скопировано" : "Скопировать 127.0.0.1:40000"}</span>
                    </button>
                  </div>
                </div>
                <div className="warp-proxy-settings__row">
                  <span>
                    Тип прокси: <strong>SOCKS5</strong> · Хост: <strong>127.0.0.1</strong> · Порт:{" "}
                    <strong>40000</strong>
                  </span>
                </div>
              </div>
            )}

            {/* Настройки раздельного туннеля (Split Tunnel) */}
            {currentMode === "split" && (
              <div className="warp-split-settings">
                <div className="warp-split-header">
                  <div>
                    <h4 style={{ margin: 0, fontSize: 13, fontWeight: 600 }}>
                      Домены для раздельного туннелирования
                    </h4>
                    <p className="warp-split-note">
                      Только указанные домены направляются через WARP. Онлайн-игры и весь остальной трафик идут напрямую.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="btn btn--ghost btn--xs"
                    onClick={() => model.resetSplitDefaults()}
                    disabled={model.busy}
                  >
                    <span>Сбросить к стандарту</span>
                  </button>
                </div>

                <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                  <span style={{ fontSize: 11, color: "var(--text-mute)" }}>Быстрое добавление:</span>
                  {QUICK_SERVICE_PRESETS.map((p) => {
                    const alreadyIn = model.splitDomains.includes(p.domain);
                    return (
                      <button
                        key={p.domain}
                        type="button"
                        className={`chip chip--xs ${alreadyIn ? "chip--ok" : "chip--mute"}`}
                        style={{ cursor: "pointer", border: "1px solid var(--line)" }}
                        onClick={() => {
                          if (alreadyIn) {
                            model.removeSplitDomain(p.domain);
                          } else {
                            model.addSplitDomain(p.domain);
                          }
                        }}
                        title={alreadyIn ? `Удалить ${p.domain}` : `Добавить ${p.domain}`}
                      >
                        {alreadyIn ? `✓ ${p.label}` : `+ ${p.label}`}
                      </button>
                    );
                  })}
                </div>

                <div className="warp-split-tags">
                  {model.splitDomains.map((domain) => (
                    <span key={domain} className="warp-split-tag">
                      <span>{domain}</span>
                      <button
                        type="button"
                        className="warp-split-tag__remove"
                        onClick={() => model.removeSplitDomain(domain)}
                        aria-label={`Удалить ${domain}`}
                        disabled={model.busy}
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
                    placeholder="Добавить домен (например, t.me или gemini.google.com)..."
                    value={newDomain}
                    onChange={(e) => setNewDomain(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        handleAddDomain();
                      }
                    }}
                    disabled={model.busy}
                  />
                  <button
                    type="button"
                    className="btn btn--outline btn--sm"
                    onClick={handleAddDomain}
                    disabled={!newDomain.trim() || model.busy}
                  >
                    <IconPlus size={14} />
                    <span>Добавить</span>
                  </button>
                </div>
              </div>
            )}
          </Panel>

          {/* Узел подключения (Endpoint Scanner) */}
          <Panel
            title="Узел подключения (Endpoint Scanner)"
            note="Сканирование узлов Cloudflare WARP для выбора минимального пинга и надёжного коннекта."
            meta={
              <span className={`chip ${model.selectedEndpoint !== "auto" ? "chip--accent" : "chip--mute"}`}>
                {model.selectedEndpoint !== "auto" ? model.selectedEndpoint : "Авто"}
              </span>
            }
          >
            <div className="warp-endpoint-actions">
              <button
                type="button"
                className="btn btn--accent btn--sm"
                onClick={() => void model.scanEndpoints()}
                disabled={model.scanningEndpoints}
              >
                {model.scanningEndpoints ? <span className="spinner" /> : <IconSearch size={14} />}
                <span>
                  {model.scanningEndpoints ? "Сканирую узлы Cloudflare…" : "Сканировать узлы (35 кандидатов)"}
                </span>
              </button>

              {model.bestEndpoint && (
                <button
                  type="button"
                  className="btn btn--outline btn--sm"
                  onClick={() => void model.setEndpoint(model.bestEndpoint!.endpoint)}
                  disabled={model.busy}
                >
                  <IconBolt size={14} />
                  <span>
                    Выбрать лучший ({model.bestEndpoint.endpoint}
                    {model.bestEndpoint.latency_ms ? ` · ${model.bestEndpoint.latency_ms} мс` : ""})
                  </span>
                </button>
              )}

              {model.selectedEndpoint !== "auto" && (
                <button
                  type="button"
                  className="btn btn--ghost btn--sm"
                  onClick={() => void model.setEndpoint("auto")}
                  disabled={model.busy}
                >
                  <span>Сбросить узел (Авто)</span>
                </button>
              )}
            </div>

            {model.scannedEndpoints.length > 0 && (
              <div className="warp-endpoint-list">
                {model.scannedEndpoints.slice(0, 8).map((item) => {
                  const isCurrent =
                    model.selectedEndpoint === item.endpoint ||
                    model.awgTunnel?.endpoint === item.endpoint;
                  return (
                    <div
                      key={item.endpoint}
                      className={`warp-endpoint-item ${isCurrent ? "is-current" : ""}`}
                    >
                      <div className="warp-endpoint-item__info">
                        <code className="warp-endpoint-item__addr">{item.endpoint}</code>
                        <span
                          className={`chip chip--xs ${
                            item.reachable ? "chip--ok" : "chip--mute"
                          }`}
                        >
                          {item.reachable && item.latency_ms
                            ? `${item.latency_ms} мс`
                            : "Недоступен"}
                        </span>
                      </div>
                      <button
                        type="button"
                        className={`btn btn--xs ${isCurrent ? "btn--accent" : "btn--outline"}`}
                        onClick={() => void model.setEndpoint(item.endpoint)}
                        disabled={!item.reachable || model.busy}
                      >
                        {isCurrent ? "Активен" : "Применить"}
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>

          {/* Генерация и экспорт конфигурации WireGuard / AmneziaWG */}
          <Panel
            title="Экспорт конфигурации (AmneziaWG / WireGuard)"
            note="Генерация профиля с параметрами обфускации (Jc=4, Jmin=40, Jmax=70) для импорта на смартфоны или сторонние клиенты."
            meta={
              <button
                type="button"
                className="btn btn--outline btn--xs"
                onClick={() => void handleGenerateConfig()}
                disabled={model.generatingConfig}
              >
                {model.generatingConfig ? <span className="spinner" /> : <IconRefresh size={12} />}
                <span>{model.generatingConfig ? "Генерация ключей…" : "Сгенерировать профиль"}</span>
              </button>
            }
          >
            {configOpen && model.generatedConfig ? (
              <div className="warp-config-view">
                <div className="warp-config-tabs">
                  <button
                    type="button"
                    className={`btn btn--sm ${configTab === "amnezia" ? "btn--accent" : "btn--outline"}`}
                    onClick={() => setConfigTab("amnezia")}
                  >
                    <span>AmneziaWG (с обфускацией DPI)</span>
                  </button>
                  <button
                    type="button"
                    className={`btn btn--sm ${configTab === "wireguard" ? "btn--accent" : "btn--outline"}`}
                    onClick={() => setConfigTab("wireguard")}
                  >
                    <span>Стандартный WireGuard</span>
                  </button>
                </div>

                <div className="warp-config-actions" style={{ display: "flex", gap: "8px", margin: "10px 0" }}>
                  <button
                    type="button"
                    className="btn btn--outline btn--sm"
                    onClick={handleCopyConfig}
                    disabled={!activeConfigText}
                  >
                    {copiedConf ? <IconCheck size={14} /> : <IconCopy size={14} />}
                    <span>{copiedConf ? "Скопировано" : "Скопировать конфиг"}</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn--outline btn--sm"
                    onClick={handleDownloadConfig}
                    disabled={!activeConfigText}
                  >
                    <IconDownload size={14} />
                    <span>Скачать .conf</span>
                  </button>
                </div>

                <textarea
                  className="textarea warp-config-textarea"
                  rows={8}
                  readOnly
                  value={activeConfigText}
                  style={{ fontFamily: "var(--font-mono)", fontSize: 12, width: "100%" }}
                />
              </div>
            ) : (
              <p style={{ margin: 0, fontSize: 12.5, color: "var(--text-dim)" }}>
                Нажмите «Сгенерировать профиль», чтобы создать ключи Curve25519 и зарегистрировать аккаунт WARP с обфускацией AmneziaWG.
              </p>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}
