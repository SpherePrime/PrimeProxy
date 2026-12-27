import { useId, useState } from "react";
import { SERVICES } from "../../data/hostsServices";
import { IconBolt, IconChevronDown, IconGamepad, IconGlobe, IconRefresh, IconShieldCheck, IconWarning } from "../Icons";
import { ServiceBadge } from "../ServiceBadge";
import { Dropdown } from "../ui/Dropdown";
import { Switch } from "../ui/Switch";
import { PresetGroup, targetDescription } from "./presetCatalog";
import { ProfileScore } from "./profileRanking";
import { DNS_PROVIDERS, DnsProviderId, TargetDnsState } from "./targetDns";

const DNS_OPTIONS = DNS_PROVIDERS.map((p) => ({
  value: p.id,
  label: p.label,
  hint: p.desc,
}));

interface ProfileTileProps {
  group: PresetGroup;
  enabled: boolean;
  disabled: boolean;
  gameProtected?: boolean;
  actionsDisabled?: boolean;
  onToggle: (target: string) => void;
  top5: ProfileScore[];
  activePreset: string;
  onSelectPreset: (target: string, presetName: string) => void;
  onFailover: (target: string) => void;
  onBenchmarkTop5?: (target: string) => void;
  benchmarking?: boolean;
  dnsState?: TargetDnsState;
  onSelectDns?: (target: string, providerId: DnsProviderId) => void;
  onTestDns?: (target: string) => void;
  testingDns?: boolean;
  isWarpFallback?: boolean;
  onToggleWarpTarget?: (target: string) => void;
}

export function ProfileTile({
  group,
  enabled,
  disabled,
  gameProtected = false,
  actionsDisabled = false,
  onToggle,
  top5,
  activePreset,
  onSelectPreset,
  onFailover,
  onBenchmarkTop5,
  benchmarking = false,
  dnsState,
  onSelectDns,
  onTestDns,
  testingDns,
  isWarpFallback,
  onToggleWarpTarget,
}: ProfileTileProps) {
  const [isOpen, setIsOpen] = useState(false);
  const detailsId = useId();

  // Проверяем, есть ли соответствие в списке известных сервисов для точечного DNS
  const hasHostsSync = SERVICES.some(
    (s) =>
      s.title.toLowerCase() === group.target.toLowerCase() ||
      s.id.toLowerCase() === group.target.toLowerCase(),
  );

  const activeItem = top5.find((p) => p.name === activePreset) || top5[0];
  const latency = activeItem ? activeItem.latencyMs : 0;
  const rank = activeItem ? activeItem.rank : 1;

  const latencyTone =
    latency <= 45 ? "tone-ok" : latency <= 85 ? "tone-warn" : "tone-fail";

  const currentDns = isWarpFallback ? "warp" : dnsState?.providerId === "warp" ? "auto" : dnsState?.providerId || "auto";
  const dnsDef = DNS_PROVIDERS.find((p) => p.id === currentDns) || DNS_PROVIDERS[0];
  const dnsLatency = dnsState?.lastLatencyMs;
  const dnsIp = dnsState?.lastResolvedIp;

  const dnsTone =
    typeof dnsLatency === "number"
      ? dnsLatency <= 35
        ? "chip--ok"
        : dnsLatency <= 80
          ? "chip--warn"
          : "chip--fail"
      : "chip--mute";

  return (
    <article
      className={`tile ${enabled ? "is-on" : ""} ${isOpen ? "is-open" : ""}`}
      aria-label={`${group.target}: ${enabled ? "включено" : "выключено"}`}
    >
      <div className="tile__row">
        <button
          type="button"
          className="tile__main"
          onClick={() => onToggle(group.target)}
          disabled={disabled || gameProtected}
          title={gameProtected ? "Сервис исключён игровым фильтром и направляется напрямую" : targetDescription(group.target)}
          aria-label={`Выбрать сервис ${group.target}`}
          aria-pressed={enabled}
        >
          <ServiceBadge name={group.target} size={34} />
          <span className="tile__text">
            <span className="tile__name">
              {group.target}
              {hasHostsSync && !isWarpFallback && !gameProtected && (
                <span className="chip chip--xs chip--hosts" title="Точечная DNS-маршрутизация и DPI-десинк">
                  DPI + DNS
                </span>
              )}
              {isWarpFallback && !gameProtected && (
                <span
                  className="chip chip--xs chip--warn"
                  title="Активирован резервный туннель Cloudflare WARP для обхода жесткой IP-блокировки"
                >
                  WARP Резерв
                </span>
              )}
            </span>
            <span className="tile__desc">
              {gameProtected ? (
                <span className="tile__game-status"><IconGamepad size={14} /> Игровой фильтр</span>
              ) : enabled && activeItem ? (
                <>
                  <span title={activeItem.name}>Профиль №{rank}</span>
                  {activeItem.measured && (
                    <span className={`tile__top5-latency ${latencyTone}`}> · {latency} мс</span>
                  )}
                  {dnsState?.status === "failed" ? <span className="tone-fail"> · DNS недоступен</span> : typeof dnsLatency === "number" && (
                    <span className="tile__dns-badge" title={`DNS: ${dnsDef.label}`}>
                      <IconGlobe size={12} /> DNS {dnsLatency} мс
                    </span>
                  )}
                </>
              ) : (
                targetDescription(group.target)
              )}
            </span>
          </span>
        </button>

        <button
          type="button"
          className={`tile__top-toggle ${isOpen ? "is-active" : ""}`}
          onClick={() => setIsOpen((prev) => !prev)}
          title={`Настройка профиля и DNS для ${group.target}`}
          aria-label={`Профили и DNS: ${group.target}`}
          aria-expanded={isOpen}
          aria-controls={isOpen ? detailsId : undefined}
        >
          <span>Профили</span>
          <IconChevronDown size={14} className={isOpen ? "icon-rotated" : ""} />
        </button>

        <Switch
          on={enabled}
          label={`Обходить ${group.target}`}
          onToggle={() => onToggle(group.target)}
          disabled={disabled || gameProtected}
        />
      </div>

      {isOpen && (
        <div id={detailsId} className="tile__top5-body">
          {/* Секция 1: Топ-5 пресетов winws */}
          <div className="tile__top5-head">
            <span>Профили для {group.target}</span>
            <span className="chip chip--sm">Автозамена при сбое</span>
          </div>

          {!enabled && (
            <p className="tile__selection-note">
              {gameProtected
                ? "Чтобы выбрать этот сервис, отключите игровой фильтр."
                : "Выбор профиля не включает обход. Включите сервис переключателем выше."}
            </p>
          )}
          <ul className="tile__top5-list">
            {top5.map((profile) => {
              const isActive = profile.name === activePreset;
              const pTone =
                profile.status === "failed"
                  ? "tone-fail"
                  : profile.latencyMs <= 45
                    ? "tone-ok"
                    : profile.latencyMs <= 85
                      ? "tone-warn"
                      : "tone-fail";

              return (
                <li
                  key={profile.name}
                  className={`tile__top5-item ${isActive ? "is-active" : ""}`}
                >
                  <div className="tile__top5-info">
                    <span className={`tile__top5-rank ${profile.rank === 1 ? "is-first" : ""}`}>
                      {profile.rank}
                    </span>
                    <span className="tile__top5-name" title={profile.name}>
                      {profile.name}
                    </span>
                    {profile.tag && profile.measured && <span className="chip chip--mute chip--sm">{profile.tag}</span>}
                  </div>

                  <div className="tile__top5-meta">
                    {profile.status === "failed" ? <span className="tone-fail">Сбой</span> : profile.measured ? (
                      <span className={`tile__top5-latency ${pTone}`} title="Измеренная задержка">
                        <IconBolt size={11} /> {profile.latencyMs} мс
                      </span>
                    ) : <span className="tone-mute">Нет замера</span>}
                    {profile.failCount > 0 && (
                      <span className="chip chip--fail chip--sm" title="Число зафиксированных сбоев">
                        сбоев: {profile.failCount}
                      </span>
                    )}
                    {isActive ? (
                      <span className="chip chip--accent chip--sm">Выбран</span>
                    ) : (
                      <button
                        type="button"
                        className="btn btn--outline btn--xs"
                        aria-label={`Выбрать профиль ${profile.name} для ${group.target}`}
                        onClick={() => onSelectPreset(group.target, profile.name)}
                        disabled={actionsDisabled}
                      >
                        Выбрать
                      </button>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>

          <div className="tile__top5-actions">
            {onBenchmarkTop5 && (
              <button
                type="button"
                className="btn btn--outline btn--xs"
                onClick={() => onBenchmarkTop5(group.target)}
                disabled={actionsDisabled || benchmarking || isWarpFallback || top5.length === 0}
                title={isWarpFallback ? "Для проверки профилей отключите WARP для этого сервиса" : "Поочерёдно проверить профили и выбрать самый быстрый"}
              >
                {benchmarking ? <span className="spinner spinner--sm" /> : <IconBolt size={12} />}
                <span>{benchmarking ? "Тестирую…" : "Живой тест профилей"}</span>
              </button>
            )}
            <button
              type="button"
              className="btn btn--ghost btn--xs"
              onClick={() => onFailover(group.target)}
              disabled={actionsDisabled || top5.length < 2}
              title="Отметить выбранный профиль как сбойный и выбрать резервный"
            >
              <IconWarning size={13} />
              <span>Выбрать резервный</span>
            </button>
          </div>

          {/* Секция 2: Точечная DNS-маршрутизация для сервиса */}
          <div className="tile__dns-box">
            <div className="tile__dns-header">
              <div className="tile__dns-title">
                <IconGlobe size={14} />
                <span>DNS-сервер для {group.target}</span>
              </div>
              <div className="tile__dns-status">
                {dnsState?.status === "failed" ? <span className="chip chip--fail">Нет ответа DNS</span> : typeof dnsLatency === "number" && (
                  <span className={`chip chip--sm ${dnsTone}`}>
                    {dnsLatency} мс
                  </span>
                )}
                {dnsIp && (
                  <span className="chip chip--sm chip--mute" title={`Чистый IP сервиса: ${dnsIp}`}>
                    IP: {dnsIp}
                  </span>
                )}
              </div>
            </div>

            <p className="tile__dns-note">
              Направляет DNS именно к этому сайту без глобальной смены DNS на сетевой карте.
            </p>

            <div className="tile__dns-controls">
              <div className="tile__dns-select-wrap">
                <Dropdown
                  value={currentDns}
                  options={DNS_OPTIONS}
                  onChange={(val) => onSelectDns?.(group.target, val as DnsProviderId)}
                  label={`DNS для ${group.target}`}
                  disabled={actionsDisabled || isWarpFallback || testingDns}
                  size="sm"
                />
              </div>

              <button
                type="button"
                className="btn btn--outline btn--xs"
                onClick={() => onTestDns?.(group.target)}
                disabled={actionsDisabled || testingDns || currentDns === "warp" || currentDns === "system"}
                title="Проверить отклик DNS и разрешить чистый IP для сервиса"
              >
                {testingDns ? <span className="spinner spinner--sm" /> : <IconRefresh size={12} />}
                <span>Проверить DNS</span>
              </button>

              <button
                type="button"
                className="btn btn--ghost btn--xs"
                onClick={() => onSelectDns?.(group.target, "system")}
                disabled={actionsDisabled || isWarpFallback || testingDns}
                title="Сбросить DNS на системный по умолчанию"
              >
                <span>Сбросить DNS</span>
              </button>

              {onToggleWarpTarget && (
                <button
                  type="button"
                  className={`btn btn--xs ${isWarpFallback ? "btn--accent" : "btn--outline"}`}
                  onClick={() => onToggleWarpTarget(group.target)}
                  disabled={actionsDisabled}
                  aria-pressed={Boolean(isWarpFallback)}
                  title="Направить трафик и DoH DNS этого сервиса через Cloudflare WARP (без локальной подмены hosts)"
                >
                  <IconShieldCheck size={12} />
                  <span>
                    {isWarpFallback ? "Трафик и DNS через WARP (вкл.)" : "Трафик и DNS через WARP"}
                  </span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </article>
  );
}
