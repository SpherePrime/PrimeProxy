import { useState } from "react";
import {
  IconBolt,
  IconCheck,
  IconClose,
  IconCopy,
  IconDownload,
  IconExternal,
  IconLayers,
  IconPlus,
  IconRefresh,
  IconSearch,
  IconShield,
  IconStop,
} from "../Icons";
import type { WarpMode } from "../../electronBridge";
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

const SPLIT_PRESETS = [
  "gosuslugi.ru",
  "sberbank.ru",
  "vk.com",
  "yandex.ru",
  "ozon.ru",
  "wildberries.ru",
];

interface WarpModeOption {
  id: WarpMode;
  title: string;
  desc: string;
  badge: string;
}

function getModeOptions(proxyAddress: string): WarpModeOption[] {
  return [
    {
      id: "proxy",
      title: "Локальный прокси",
      desc: `Поднимает SOCKS5-прокси на ${proxyAddress}. Трафик ОС идёт напрямую — проксируются выбранные программы.`,
      badge: "SOCKS5",
    },
    {
      id: "warp",
      title: "Трафик и DNS (UDP)",
      desc: "Полный системный туннель WARP с защитой всего трафика и UDP DNS через 1.1.1.1.",
      badge: "Полный туннель",
    },
    {
      id: "warp+doh",
      title: "Трафик и DNS (HTTPS)",
      desc: "Полный туннель WARP в сочетании с шифрованным DNS over HTTPS (DoH).",
      badge: "Туннель + DoH",
    },
    {
      id: "warp+dot",
      title: "Трафик и DNS (TLS)",
      desc: "Полный туннель WARP в сочетании с шифрованным DNS over TLS (DoT).",
      badge: "Туннель + DoT",
    },
    {
      id: "tunnel_only",
      title: "Только трафик",
      desc: "Весь трафик направляется через туннель WARP без изменения системных настроек DNS.",
      badge: "Без подмены DNS",
    },
    {
      id: "doh",
      title: "Только DNS (HTTPS)",
      desc: "Шифрует только DNS-запросы через 1.1.1.1 (DoH). Основной трафик идёт напрямую.",
      badge: "Только DoH",
    },
    {
      id: "dot",
      title: "Только DNS (TLS)",
      desc: "Шифрует только DNS-запросы через 1.1.1.1 (DoT). Основной трафик идёт напрямую.",
      badge: "Только DoT",
    },
    {
      id: "split",
      title: "Раздельный туннель",
      desc: "Туннелирует весь трафик через WARP, кроме указанных доменов и IP/CIDR-исключений.",
      badge: "Exclude",
    },
  ];
}

const MODE_LABELS: Record<WarpMode, string> = {
  proxy: "Локальный прокси",
  warp: "Трафик и DNS (UDP)",
  "warp+doh": "Трафик и DNS (HTTPS)",
  "warp+dot": "Трафик и DNS (TLS)",
  tunnel_only: "Только трафик",
  doh: "Только DNS (HTTPS)",
  dot: "Только DNS (TLS)",
  split: "Раздельный туннель",
};

export function CloudflarePage() {
  const model = useCloudflareWarp();
  const [copied, setCopied] = useState(false);
  const [newDomain, setNewDomain] = useState("");
  const [configTab, setConfigTab] = useState<"amnezia" | "wireguard">("amnezia");
  const [copiedConf, setCopiedConf] = useState(false);
  const [configOpen, setConfigOpen] = useState(false);

  const status = model.status;
  const isConnected = Boolean(status?.connected);
  const isConnecting = Boolean(status?.connecting && !isConnected);
  const currentMode: WarpMode = status?.mode || "proxy";
  const proxyPort = status?.proxyPort || 40000;
  const proxyAddress = `127.0.0.1:${proxyPort}`;
  const currentProtocol = status?.protocol === "wireguard" ? "WireGuard" : "MASQUE";
  const modeOptions = getModeOptions(proxyAddress);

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

  const modeTitle = MODE_LABELS[currentMode] || "Локальный прокси";

  const heroNote = isConnected
    ? currentMode === "proxy"
      ? `Работает в режиме локального SOCKS5-прокси на ${proxyAddress}. Трафик ОС идёт напрямую — направляйте через прокси нужные браузеры и программы.`
      : currentMode === "doh" || currentMode === "dot"
        ? `Шифруются только DNS-запросы через 1.1.1.1 (${currentMode === "doh" ? "DNS over HTTPS" : "DNS over TLS"}). Основной сетевой трафик идёт напрямую.`
        : currentMode === "tunnel_only"
          ? "Весь исходящий трафик защищён туннелем Cloudflare WARP, системный DNS остаётся без изменений."
          : currentMode === "split"
            ? "Весь трафик направляется через WARP, за исключением доменов и подсетей из списка исключений ниже."
            : "Весь исходящий интернет-трафик компьютера защищён и направляется через зашифрованный туннель Cloudflare WARP."
    : isConnecting
      ? "Устанавливается защищённое соединение с краевой сетью Cloudflare… Нажмите кнопку ещё раз, чтобы отменить."
      : "Нажмите кнопку для подключения. Ниже можно выбрать любой из 7 официальных режимов WARP или раздельный туннель.";

  const proxyWarpOn = currentMode === "proxy" && isConnected && status?.proxyTrace?.warp?.toLowerCase() === "on";
  const traceWarpLabel = proxyWarpOn
    ? "WARP в SOCKS5: Включён (ON)"
    : currentMode === "proxy" && isConnected && status?.trace?.warp?.toLowerCase() !== "on"
      ? "Прокси активен (ОС: напрямую)"
      : status?.trace?.warp?.toLowerCase() === "on"
        ? "Включён (ON)"
        : "Прямое (OFF)";

  const displayIp =
    proxyWarpOn && status?.proxyTrace?.ip
      ? status.proxyTrace.ip
      : status?.trace?.ip || "Запрос к Cloudflare...";

  const displayColo =
    proxyWarpOn && status?.proxyTrace?.colo
      ? status.proxyTrace.colo
      : status?.trace?.colo || "Определение...";

  const displayLatency =
    proxyWarpOn && status?.proxyTrace?.latency_ms
      ? `${status.proxyTrace.latency_ms} мс (SOCKS5)`
      : model.latencyMs
        ? `${model.latencyMs} мс`
        : "измерение...";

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
        eyebrow="Безопасность"
        title={
          <>
            Cloudflare <em>WARP</em>
          </>
        }
        lead="Быстрый и приватный туннель Cloudflare WARP: все 7 официальных режимов, раздельный туннель, подбор узла и резервный профиль AmneziaWG."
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
                  {model.installProgress?.label || "Выполняется автоматическая установка Cloudflare WARP..."} (
                  {model.installProgress?.percent || 0}%)
                </span>
              </span>
            ) : (
              <span>Служба Cloudflare WARP не обнаружена в Windows. Нажмите для автоматической установки:</span>
            )}
          </Notice>
        )}

        {status?.installed && status.registrationMissing && (
          <Notice
            tone="warn"
            actions={
              <button
                type="button"
                className="btn btn--accent btn--xs"
                onClick={() => void model.register()}
                disabled={model.busy}
              >
                <span>Зарегистрировать</span>
              </button>
            }
          >
            <span>Регистрация клиента Cloudflare WARP отсутствует или сброшена. Выполните регистрацию:</span>
          </Notice>
        )}

        {status?.installed && status.unable && !status.registrationMissing && !model.error && (
          <Notice tone="warn">
            <span>
              Служба WARP не смогла установить соединение{status.reason ? ` (${status.reason})` : ""}. Попробуйте переключить протокол на WireGuard или сменить узел подключения.
            </span>
          </Notice>
        )}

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
          <span className="eyebrow">Cloudflare Edge Network</span>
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
              { label: "Режим", value: modeTitle },
              { label: "Протокол", value: currentProtocol },
              {
                label: "Задержка",
                value: model.latencyMs ? `${model.latencyMs} мс` : "замер...",
              },
              {
                label: "Дата-центр",
                value:
                  proxyWarpOn && status?.proxyTrace?.colo
                    ? status.proxyTrace.colo
                    : status?.trace?.colo || "авто",
              },
              {
                label: "Аптайм",
                value: isConnected ? formatUptime(model.uptimeSeconds) : "—",
              },
            ]}
          />
        </div>
      </section>

      <div className="layout">
        <div className="layout__main">
          {/* Режимы работы */}
          <Panel
            title="Режим работы WARP"
            note="Все 7 официальных режимов Cloudflare WARP и раздельный туннель с исключениями."
          >
            <div className="warp-modes">
              {modeOptions.map((item) => {
                const active = currentMode === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    data-warp-mode={item.id}
                    className={`warp-mode-card ${active ? "is-active" : ""}`}
                    onClick={() => void model.setMode(item.id)}
                    disabled={model.busy}
                  >
                    <div className="warp-mode-card__head">
                      <h4 className="warp-mode-card__title">{item.title}</h4>
                      {active && <span className="chip chip--accent chip--xs">Выбран</span>}
                    </div>
                    <p className="warp-mode-card__desc">{item.desc}</p>
                    <span className="chip chip--mute chip--sm warp-mode-card__badge">
                      {item.badge}
                    </span>
                  </button>
                );
              })}
            </div>

            {/* Настройки подключения для режима Локальный прокси */}
            {currentMode === "proxy" && (
              <div className="warp-proxy-settings">
                <div className="warp-proxy-settings__row">
                  <span>Параметры подключения SOCKS5 для браузеров и программ:</span>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <span
                      className={`chip chip--xs ${
                        !isConnected
                          ? "chip--mute"
                          : status?.proxyListening
                            ? "chip--ok"
                            : "chip--warn"
                      }`}
                    >
                      {!isConnected
                        ? "Прокси остановлен"
                        : status?.proxyListening
                          ? `Порт ${proxyPort} слушает`
                          : `Порт ${proxyPort} не отвечает`}
                    </span>
                    <button type="button" className="btn btn--outline btn--xs" onClick={copyProxy}>
                      {copied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                      <span>{copied ? "Скопировано" : "Скопировать адрес"}</span>
                    </button>
                  </div>
                </div>
                <div className="warp-proxy-settings__row">
                  <span>
                    Тип прокси: <strong>SOCKS5</strong>
                  </span>
                  <span>
                    Хост: <code className="warp-proxy-settings__code">127.0.0.1</code>
                  </span>
                  <span>
                    Порт: <code className="warp-proxy-settings__code">{proxyPort}</code>
                  </span>
                </div>
              </div>
            )}

            {/* Настройки разделённого туннелирования */}
            {currentMode === "split" && (
              <div className="warp-split-settings">
                <div className="warp-split-header">
                  <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <IconLayers size={14} />
                    <strong style={{ fontSize: "13px" }}>
                      Исключения раздельного туннеля (Exclude)
                    </strong>
                  </div>
                  <span className="chip chip--mute chip--xs">Все, кроме списка</span>
                </div>

                <p className="warp-split-note">
                  Указанные домены, IP-адреса и подсети (CIDR) идут напрямую, минуя туннель WARP.
                  Фильтрация по <code>.exe</code> клиентом Cloudflare WARP не поддерживается — для
                  отдельных программ используйте режим <strong>Локальный прокси</strong> ({proxyAddress}).
                </p>

                <div className="warp-split-tags">
                  {model.splitDomains.length === 0 ? (
                    <span style={{ fontSize: 12, color: "var(--text-mute)" }}>
                      Список исключений пуст — весь трафик идёт через WARP.
                    </span>
                  ) : (
                    model.splitDomains.map((d) => (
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
                    ))
                  )}
                </div>

                <div className="warp-split-input-row">
                  <input
                    type="text"
                    className="warp-split-input"
                    placeholder="Добавить домен или IP/CIDR (например, vk.com, 192.168.0.0/16)..."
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
                  <span style={{ fontSize: 11, color: "var(--text-mute)" }}>Быстрые исключения (РФ):</span>
                  {SPLIT_PRESETS.map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      className="chip chip--xs chip--mute"
                      style={{ cursor: "pointer", border: "1px solid var(--line)" }}
                      onClick={() => model.addSplitDomain(preset)}
                      title={`Добавить ${preset} в исключения`}
                    >
                      + {preset}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </Panel>

          {/* Встроенный туннель AmneziaWG WARP (sing-box-lx) */}
          <Panel
            title="Встроенный туннель AmneziaWG WARP (обход блокировки warp-cli)"
            note="Использует движок sing-box-lx с обфускацией AmneziaWG (Jc=4, Jmin=40, Jmax=70) — подключается даже там, где официальный warp-cli заблокирован провайдером."
          >
            <div className="warp-awg">
              <div className="warp-awg-badges">
                <span
                  className={`chip chip--xs ${
                    model.awgTunnel?.running ? "chip--ok" : "chip--mute"
                  }`}
                >
                  {model.awgTunnel?.running
                    ? `Активен${model.awgTunnel.pid ? ` · PID ${model.awgTunnel.pid}` : ""}`
                    : "Остановлен"}
                </span>
                <span
                  className={`chip chip--xs ${
                    model.awgTunnel?.core_installed ? "chip--ok" : "chip--warn"
                  }`}
                >
                  {model.awgTunnel?.core_installed
                    ? "Ядро sing-box-lx готово"
                    : "Не установлено"}
                </span>
              </div>
              {(model.awgTunnel?.running ||
                model.awgTunnel?.endpoint ||
                model.awgTrace?.warp) && (
                <div className="warp-awg-status-bar">
                  <span className="chip chip--xs chip--mute">
                    Узел: {model.awgTunnel?.endpoint || "Авто"}
                  </span>
                  <span
                    className={`chip chip--xs ${
                      (model.awgTrace?.warp || model.awgTunnel?.warp || "").toLowerCase() === "on"
                        ? "chip--ok"
                        : "chip--mute"
                    }`}
                  >
                    WARP:{" "}
                    {(
                      model.awgTrace?.warp ||
                      model.awgTunnel?.warp ||
                      (model.awgTunnel?.running ? "ON" : "OFF")
                    ).toUpperCase()}
                  </span>
                  {(model.awgTrace?.colo || model.awgTunnel?.colo) && (
                    <span className="chip chip--xs chip--accent">
                      Colo: {model.awgTrace?.colo || model.awgTunnel?.colo}
                    </span>
                  )}
                  {(model.awgTrace?.ip || model.awgTunnel?.ip) && (
                    <span className="chip chip--xs chip--mute">
                      IP: {model.awgTrace?.ip || model.awgTunnel?.ip}
                    </span>
                  )}
                </div>
              )}

              <div className="warp-awg-modes" role="group" aria-label="Режим туннеля AmneziaWG WARP">
                {(
                  [
                    { id: "split", title: "Только выбранные домены (рекомендуется)" },
                    { id: "proxy", title: "Локальный SOCKS5" },
                    { id: "full", title: "Весь трафик (TUN)" },
                  ] as Array<{ id: AwgTunnelMode; title: string }>
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    data-awg-mode={item.id}
                    className={`btn btn--sm ${
                      model.awgMode === item.id ? "btn--accent" : "btn--outline"
                    }`}
                    onClick={() => model.setAwgMode(item.id)}
                    disabled={model.awgBusy}
                  >
                    {item.title}
                  </button>
                ))}
              </div>

              {model.awgMode === "full" && (
                <p className="warp-split-note">
                  Внимание: режим «Весь трафик (TUN)» направляет через WARP весь трафик ПК (кроме
                  .ru/.su). Для повседневной работы и игр рекомендуется раздельный режим по доменам.
                </p>
              )}

              {model.awgMode === "split" && (
                <div className="field">
                  <label className="field__label" htmlFor="awg-domains-input">
                    Домены для туннелирования через AmneziaWG WARP
                  </label>
                  <textarea
                    id="awg-domains-input"
                    className="textarea warp-awg-domains"
                    rows={3}
                    value={model.awgDomains}
                    onChange={(e) => model.setAwgDomains(e.target.value)}
                    placeholder="telegram.org, t.me, gemini.google.com, notion.so..."
                    disabled={model.awgBusy}
                  />
                </div>
              )}

              <div className="warp-awg-actions">
                {model.awgTunnel?.running ? (
                  <button
                    type="button"
                    className="btn btn--danger btn--sm"
                    onClick={() => void model.stopAwgTunnel()}
                    disabled={model.awgBusy}
                  >
                    {model.awgBusy ? <span className="spinner" /> : <IconStop size={14} />}
                    <span>{model.awgBusy ? "Остановка…" : "Отключить"}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn--accent btn--sm"
                    onClick={() => void model.startAwgTunnel()}
                    disabled={model.awgBusy}
                  >
                    {model.awgBusy ? <span className="spinner" /> : <IconBolt size={14} />}
                    <span>{model.awgBusy ? "Подключение…" : "Подключить AmneziaWG WARP"}</span>
                  </button>
                )}

                <button
                  type="button"
                  className="btn btn--outline btn--sm"
                  onClick={() => void model.installAwgCore()}
                  disabled={model.awgBusy}
                >
                  <IconDownload size={14} />
                  <span>Установить / проверить ядро</span>
                </button>
              </div>
            </div>
          </Panel>

          {/* Узел подключения (Endpoint Scanner) */}
          <Panel
            title="Узел подключения (Endpoint)"
            note="Сканирование и выбор самого быстрого адреса Cloudflare WARP через Rust-ядро."
            meta={
              <span className={`chip ${status?.endpoint ? "chip--accent" : "chip--mute"}`}>
                {status?.endpoint || "Авто"}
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
                  {model.scanningEndpoints ? "Сканирую узлы…" : "Сканировать узлы (Rust)"}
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
                    Подобрать лучший ({model.bestEndpoint.endpoint}
                    {model.bestEndpoint.latency_ms ? ` · ${model.bestEndpoint.latency_ms} мс` : ""})
                  </span>
                </button>
              )}

              <button
                type="button"
                className="btn btn--ghost btn--sm"
                onClick={() => void model.setEndpoint("auto")}
                disabled={model.busy}
              >
                <span>Сбросить узел (Авто)</span>
              </button>
            </div>

            {model.scannedEndpoints.length > 0 && (
              <div className="warp-endpoint-list">
                {model.scannedEndpoints.slice(0, 8).map((item) => {
                  const isCurrent = status?.endpoint === item.endpoint;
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

          {/* Резервный конфиг WARP / AmneziaWG */}
          <Panel
            title="Конфиг WARP / AmneziaWG (резервный)"
            note="Независимый профиль WireGuard и AmneziaWG (Jc=4, Jmin=40, Jmax=70) для обхода DPI-блокировок."
            meta={
              <button
                type="button"
                className="btn btn--ghost btn--xs"
                onClick={() => setConfigOpen((v) => !v)}
              >
                {configOpen ? "Свернуть" : "Развернуть"}
              </button>
            }
          >
            <div className="warp-config-toolbar">
              <button
                type="button"
                className="btn btn--outline btn--sm"
                onClick={() => void handleGenerateConfig()}
                disabled={model.generatingConfig}
              >
                {model.generatingConfig ? <span className="spinner" /> : <IconShield size={14} />}
                <span>
                  {model.generatingConfig ? "Генерация…" : "Сгенерировать конфиг (Rust)"}
                </span>
              </button>

              {model.generatedConfig && (
                <div className="warp-config-tabs">
                  <button
                    type="button"
                    className={`btn btn--xs ${configTab === "amnezia" ? "btn--accent" : "btn--ghost"}`}
                    onClick={() => setConfigTab("amnezia")}
                  >
                    AmneziaWG (обход DPI)
                  </button>
                  <button
                    type="button"
                    className={`btn btn--xs ${configTab === "wireguard" ? "btn--accent" : "btn--ghost"}`}
                    onClick={() => setConfigTab("wireguard")}
                  >
                    WireGuard
                  </button>
                </div>
              )}
            </div>

            {configOpen && (
              <div className="warp-config-body">
                {model.generatedConfig ? (
                  <>
                    <div className="warp-config-meta">
                      <span className="chip chip--xs chip--mute">
                        Узел: {model.generatedConfig.endpoint}
                      </span>
                      <span className="chip chip--xs chip--mute">
                        IPv4: {model.generatedConfig.address_v4}
                      </span>
                    </div>
                    <textarea
                      className="textarea warp-config-preview"
                      readOnly
                      value={activeConfigText}
                      aria-label="Сгенерированная конфигурация WARP"
                    />
                    <div className="warp-config-actions">
                      <button
                        type="button"
                        className="btn btn--outline btn--sm"
                        onClick={handleCopyConfig}
                      >
                        {copiedConf ? <IconCheck size={14} /> : <IconCopy size={14} />}
                        <span>{copiedConf ? "Скопировано" : "Копировать"}</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn--accent btn--sm"
                        onClick={handleDownloadConfig}
                      >
                        <IconDownload size={14} />
                        <span>Скачать .conf</span>
                      </button>
                    </div>
                  </>
                ) : (
                  <p className="warp-split-note">
                    Нажмите «Сгенерировать конфиг (Rust)», чтобы зарегистрировать отдельный ключ
                    Cloudflare WARP и получить готовый файл для AmneziaVPN (с обфускацией{" "}
                    <code>Jc=4, Jmin=40, Jmax=70</code>) или стандартного WireGuard-клиента.
                  </p>
                )}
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
                <span className="warp-trace-item__value">{displayIp}</span>
              </div>
              <div className="warp-trace-item">
                <span className="warp-trace-item__label">Узел Cloudflare (Colo)</span>
                <span className="warp-trace-item__value">{displayColo}</span>
              </div>
              <div className="warp-trace-item">
                <span className="warp-trace-item__label">Статус WARP на узле</span>
                <span className="warp-trace-item__value">{traceWarpLabel}</span>
              </div>
              <div className="warp-trace-item">
                <span className="warp-trace-item__label">Пинг до 1.1.1.1</span>
                <span className="warp-trace-item__value">{displayLatency}</span>
              </div>
            </div>
            {currentMode === "proxy" && (
              <p className="warp-trace-hint">
                {proxyWarpOn
                  ? `Проверка через SOCKS5 127.0.0.1:${proxyPort} подтвердила активный туннель WARP (ON). Прямые запросы ОС при этом идут мимо туннеля (${status?.trace?.warp?.toUpperCase() || "OFF"}).`
                  : `В режиме «Локальный прокси» прямые запросы ОС идут мимо туннеля (OFF), а трафик программ, подключённых к ${proxyAddress}, проходит через Cloudflare WARP.`}
              </p>
            )}
          </Panel>
        </div>

        {/* Правая колонка: официальная служба Cloudflare WARP */}
        <aside className="layout__side layout__side--sticky">
          <Panel
            title="Служба Cloudflare WARP"
            note="Официальный клиент Cloudflare (1.1.1.1) для системного туннелирования."
          >
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                {status?.installed ? (
                  <span className="chip chip--ok">Служба WARP найдена</span>
                ) : (
                  <span className="chip chip--warn">Не установлена</span>
                )}
                <span className="chip chip--mute">CLI-мост</span>
              </div>

              {status?.installed ? (
                <>
                  <p style={{ margin: 0, fontSize: "12.5px", color: "var(--text-dim)", lineHeight: 1.5 }}>
                    Управление системной службой Cloudflare WARP: все 7 официальных режимов,
                    локальный SOCKS5 на <code>{proxyAddress}</code> и исключения.
                  </p>

                  <div className="warp-proto-box">
                    <div className="warp-proto-box__head">
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                        <IconShield size={13} />
                        <strong>Протокол туннеля</strong>
                      </span>
                      <span className="chip chip--mute chip--xs">{currentProtocol}</span>
                    </div>
                    <div className="warp-proto-row">
                      <button
                        type="button"
                        className={`btn btn--sm ${currentProtocol === "MASQUE" ? "btn--accent" : "btn--outline"}`}
                        onClick={() => void model.setProtocol("MASQUE")}
                        disabled={model.busy}
                      >
                        MASQUE
                      </button>
                      <button
                        type="button"
                        className={`btn btn--sm ${currentProtocol === "WireGuard" ? "btn--accent" : "btn--outline"}`}
                        onClick={() => void model.setProtocol("WireGuard")}
                        disabled={model.busy}
                      >
                        WireGuard
                      </button>
                    </div>
                    <p className="warp-proto-box__hint">
                      Если подключение зависает на «Подключение…» или провайдер блокирует QUIC/UDP, переключитесь на WireGuard.
                    </p>
                  </div>
                </>
              ) : (
                <>
                  <p style={{ margin: 0, fontSize: "12.5px", color: "var(--text-dim)", lineHeight: 1.5 }}>
                    Для работы WARP требуется официальный клиент Cloudflare WARP (1.1.1.1).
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

              <div className="warp-service-actions">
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
                {status?.installed && (
                  <button
                    type="button"
                    className="btn btn--ghost btn--sm"
                    onClick={() => void model.register()}
                    disabled={model.busy}
                    title="Создать новую регистрацию клиента Cloudflare WARP"
                  >
                    <span>Перерегистрировать</span>
                  </button>
                )}
              </div>
            </div>
          </Panel>
        </aside>
      </div>
    </div>
  );
}
