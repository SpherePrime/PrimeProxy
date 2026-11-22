import { useCallback, useEffect, useMemo, useState } from "react";
import { DnsCurrent, DnsSetError, fetchProviders, GROUP_ORDER, Providers, queryDns, setDns } from "../../api";
import { elevationBridge } from "../../electronBridge";
import { IconBolt, IconCheck, IconRefresh } from "../Icons";
import { ServiceBadge } from "../ServiceBadge";
import { EmptyState } from "../ui/EmptyState";
import { Notice } from "../ui/Notice";
import { Panel } from "../ui/Panel";

const AUTO = "__auto__";

interface DnsOption {
  id: string;
  name: string;
  desc: string;
  servers: string[];
  doh: boolean;
  status?: string;
}

const STATUS_LABEL: Record<string, string> = { blocked: "блокируется", at_risk: "под риском" };
const STATUS_TONE: Record<string, string> = { blocked: "chip--fail", at_risk: "chip--warn" };

function buildOptions(providers: Providers): DnsOption[] {
  const seen = new Set<string>();
  const options: DnsOption[] = [];
  for (const group of GROUP_ORDER) {
    for (const [name, data] of Object.entries(providers[group] || {})) {
      const servers = data.ipv4 ?? [];
      if (seen.has(name) || servers.length === 0 || data.local_proxy) continue;
      seen.add(name);
      options.push({ id: name, name, desc: data.desc ?? "", servers, doh: Boolean(data.doh), status: data.status });
    }
  }
  return options;
}

interface DnsChooserProps {
  current: DnsCurrent | null;
  onApplied: () => void;
}

export function DnsChooser({ current, onApplied }: DnsChooserProps) {
  const [providers, setProviders] = useState<Providers>({});
  const [selected, setSelected] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [latencies, setLatencies] = useState<Record<string, number | null>>({});
  const [probing, setProbing] = useState(false);

  useEffect(() => {
    fetchProviders()
      .then(setProviders)
      .catch((e) => setError(String((e as Error).message)));
  }, []);

  const options = useMemo(() => buildOptions(providers), [providers]);

  const measureLatencies = useCallback(async (opts: DnsOption[]) => {
    if (opts.length === 0) return;
    setProbing(true);
    const probeDomain = "cloudflare.com";
    const batchSize = 4;
    for (let i = 0; i < opts.length; i += batchSize) {
      const batch = opts.slice(i, i + batchSize);
      await Promise.all(
        batch.map(async (opt) => {
          const srv = opt.servers[0];
          if (!srv) return;
          try {
            const res = await queryDns(probeDomain, srv);
            setLatencies((prev) => ({ ...prev, [opt.id]: res.ok && typeof res.ms === "number" ? res.ms : null }));
          } catch {
            setLatencies((prev) => ({ ...prev, [opt.id]: null }));
          }
        })
      );
    }
    setProbing(false);
  }, []);

  useEffect(() => {
    if (options.length > 0 && Object.keys(latencies).length === 0 && !probing) {
      void measureLatencies(options);
    }
  }, [options, measureLatencies, latencies, probing]);

  const systemServers = useMemo(() => new Set(current?.system.map((entry) => entry.server) ?? []), [current]);
  const activeId = useMemo(() => {
    const match = options.find((option) => option.servers.some((server) => systemServers.has(server)));
    return match ? match.id : AUTO;
  }, [options, systemServers]);

  const chosen = selected ?? activeId;
  const chosenOption = options.find((option) => option.id === chosen);
  const changed = chosen !== activeId;

  async function apply() {
    setSaving(true);
    setError("");
    setNotice("");
    try {
      if (chosen === AUTO) await setDns([], current?.interface ?? "", true);
      else if (chosenOption) await setDns(chosenOption.servers.slice(0, 2), current?.interface ?? "");
      setNotice(chosen === AUTO ? "DNS снова выдаётся автоматически." : `DNS переключён на ${chosenOption?.name}.`);
      setSelected(null);
      onApplied();
    } catch (e) {
      if (e instanceof DnsSetError && e.status === 409) {
        const bridge = elevationBridge();
        if (bridge) {
          const result = await bridge.request({ autostart: false });
          if (!result.ok) setError(result.error ?? "Права не выданы.");
          else setNotice("Приложение перезапускается с правами администратора — затем выберите DNS ещё раз.");
        } else {
          setError("Для смены DNS нужны права администратора.");
        }
      } else {
        setError(String((e as Error).message));
      }
    } finally {
      setSaving(false);
    }
  }

  const activeName = activeId === AUTO ? "автоматически" : options.find((option) => option.id === activeId)?.name;

  return (
    <Panel
      title="Какой DNS использовать"
      note={
        current?.interface
          ? `Подключение «${current.interface}» · сейчас: ${activeName ?? "—"}`
          : "Выберите сервер и нажмите «Применить»."
      }
      meta={
        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          <button
            type="button"
            className="btn btn--outline btn--sm"
            onClick={() => void measureLatencies(options)}
            disabled={probing || options.length === 0}
            title="Замерить задержку отклика до DNS серверов"
          >
            {probing ? <span className="spinner" /> : <IconBolt size={14} />}
            {probing ? "Замеряю…" : "Замерить задержку"}
          </button>
          <button
            type="button"
            className="btn btn--ghost btn--sm"
            onClick={async () => {
              setSaving(true);
              try {
                await setDns([], current?.interface ?? "", true);
                setNotice("DNS успешно сброшен на автоматический (DHCP от провайдера).");
                setSelected(AUTO);
                onApplied();
              } catch (e) {
                setError(String((e as Error).message));
              } finally {
                setSaving(false);
              }
            }}
            disabled={saving || !current}
            title="Сбросить все настройки DNS на системные (DHCP)"
          >
            Сбросить DNS
          </button>
          <button
            type="button"
            className="btn btn--accent"
            onClick={() => void apply()}
            disabled={saving || !changed || !current}
          >
            {saving ? <span className="spinner" /> : <IconCheck size={16} />}
            {saving ? "Применяю…" : "Применить"}
          </button>
        </div>
      }
    >
      {error && <Notice tone="error">{error}</Notice>}
      {notice && <Notice tone="ok">{notice}</Notice>}

      {options.length === 0 && !error ? (
        <EmptyState title="Загружаю список серверов…" loading />
      ) : (
        <div className="dns-options" role="radiogroup" aria-label="DNS-сервер">
          <button
            type="button"
            role="radio"
            aria-checked={chosen === AUTO}
            className={`dns-option ${chosen === AUTO ? "is-selected" : ""}`}
            onClick={() => setSelected(AUTO)}
          >
            <span className="dns-option__icon" aria-hidden="true">
              <IconRefresh size={16} />
            </span>
            <span className="dns-option__text">
              <span className="dns-option__name">Автоматически</span>
              <span className="dns-option__desc">DNS от роутера или провайдера</span>
            </span>
            {activeId === AUTO && <span className="chip chip--accent">сейчас</span>}
          </button>
          {options.map((option) => (
            <button
              type="button"
              role="radio"
              key={option.id}
              aria-checked={chosen === option.id}
              className={`dns-option ${chosen === option.id ? "is-selected" : ""}`}
              onClick={() => setSelected(option.id)}
              title={option.servers.join(", ")}
            >
              <ServiceBadge name={option.name} size={34} />
              <span className="dns-option__text">
                <span className="dns-option__name">{option.name}</span>
                <span className="dns-option__desc">{option.desc || option.servers[0]}</span>
              </span>
              <span className="dns-option__chips">
                {latencies[option.id] !== undefined && (
                  <span
                    className={`chip ${
                      latencies[option.id] === null
                        ? "chip--fail"
                        : latencies[option.id]! < 40
                        ? "chip--ok"
                        : latencies[option.id]! < 90
                        ? "chip--warn"
                        : "chip--fail"
                    }`}
                    title="Задержка ответа"
                  >
                    {latencies[option.id] === null ? "—" : `${latencies[option.id]} мс`}
                  </span>
                )}
                {activeId === option.id ? (
                  <span className="chip chip--accent">сейчас</span>
                ) : option.status ? (
                  <span className={`chip ${STATUS_TONE[option.status] ?? ""}`}>
                    {STATUS_LABEL[option.status] ?? option.status}
                  </span>
                ) : option.doh ? (
                  <span className="chip chip--ok">DoH</span>
                ) : null}
              </span>
            </button>
          ))}
        </div>
      )}
    </Panel>
  );
}
