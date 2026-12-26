import {
  fetchCheckStatus, fetchWsStatus, HostlistMode, PresetInfo, probeSites, startWs, stopWs, WsStartError, WsStatus,
} from "../../api";

export function strategyLabel(name: string) {
  const label = name.replace(/^general /i, "").replace(/ \(game filter\)$/i, "");
  return /^\d/.test(label) ? `General · ${label}` : label.replace(/ (\d+\.\d+\.\d+)$/, " · $1");
}

const natural = new Intl.Collator("en", { numeric: true, sensitivity: "base" });

export function strategyCatalog(presets: PresetInfo[]) {
  return presets.filter((p) => p.strategy).sort((a, b) => natural.compare(strategyLabel(a.name), strategyLabel(b.name)));
}

export function restoreSession(previous: WsStatus, port: number, mode: HostlistMode, gameFilter: boolean) {
  return startWs({ ...previous, names: previous.names ?? [] }, previous.qnum ?? port,
    previous.hostlist_mode ?? mode, previous.game_filter ?? gameFilter);
}

export interface StrategyResult {
  name: string;
  opened: number;
  ms: number;
}

export interface StrategyReport {
  domains: string[];
  top: StrategyResult[];
  failed: number;
}

interface Session {
  status: WsStatus;
  port: number;
  gameFilter: boolean;
  excludedDomains?: string[];
  mode: HostlistMode;
}

async function pauseSession({ status }: Session) {
  const current = await fetchWsStatus();
  if (current.running !== status.running || (current.running && current.pid !== status.pid)) {
    throw new Error("Состояние обхода изменилось. Повторите попытку.");
  }
  if (!current.running) return;
  if (!current.pid || (!current.names?.length && !current.custom_sites?.length)) {
    throw new Error("Не удалось определить текущие профили.");
  }
  await stopWs(current.pid);
  return current;
}

async function resumeSession(previous: WsStatus, { port, mode, gameFilter }: Session) {
  try {
    if ((await fetchWsStatus()).running) throw new Error("Сейчас работает другой процесс.");
    const restored = await restoreSession(previous, port, mode, gameFilter);
    const current = await fetchWsStatus();
    if (!current.running || current.pid !== restored.pid) throw new Error("Движок не запустился.");
  } catch (error) {
    throw new Error(`Не удалось восстановить обход: ${(error as Error).message}`);
  }
}

function systemSelection(name: string, session: Session) {
  return { names: [name], system_wide: true, ...(session.excludedDomains?.length && { excluded_domains: session.excludedDomains }) };
}

export async function applyStrategy(name: string, session: Session) {
  const previous = await pauseSession(session);
  if (!previous) return;
  try {
    const started = await startWs(systemSelection(name, session), session.port, "none", session.gameFilter);
    const current = await fetchWsStatus();
    if (!current.running || current.pid !== started.pid) throw new Error("Стратегия не запустилась.");
    return current;
  } catch (error) {
    await resumeSession(previous, session);
    throw error;
  }
}

export async function compareStrategies(
  strategies: PresetInfo[], domains: string[], session: Session, signal: AbortSignal,
  progress: (name: string, index: number) => void,
): Promise<StrategyReport> {
  const check = await fetchCheckStatus();
  if (check.started_at !== null && !check.done) throw new Error("Дождитесь окончания проверки сайтов.");
  signal.throwIfAborted();
  const previous = await pauseSession(session);
  const scores: StrategyResult[] = [];
  let failed = 0;
  let lastFailure = "";
  try {
    for (const [index, { name }] of strategies.entries()) {
      signal.throwIfAborted();
      progress(name, index);
      let pid: number;
      try {
        const started = await startWs(systemSelection(name, session), session.port, "none", session.gameFilter);
        pid = started.pid;
      } catch (error) {
        if (!(error instanceof WsStartError) || error.status !== 400) throw error;
        failed++;
        lastFailure = error.message;
        continue;
      }
      let measured: StrategyResult | undefined;
      try {
        await new Promise(resolve => setTimeout(resolve, 400));
        signal.throwIfAborted();
        const current = await fetchWsStatus();
        if (!current.running || current.pid !== pid) continue;
        const results = await probeSites(domains, { attempts: 1, timeoutMs: 3500, finishBatch: true }, undefined, signal);
        signal.throwIfAborted();
        const usable = (r: typeof results[number]) => r.status !== "blocked" && !/^HTTP (?:451|5\d\d)$/.test(r.detail);
        const opened = results.filter(usable);
        const retry = results.filter(r => !usable(r)).map(r => r.domain);
        if (retry.length) {
          const second = await probeSites(retry, { attempts: 1, timeoutMs: 3500, finishBatch: true }, undefined, signal);
          signal.throwIfAborted();
          opened.push(...second.filter(usable));
        }
        if (opened.length) {
          const ms = opened.reduce((sum, r) => sum + r.ms!, 0) / opened.length;
          measured = { name, opened: opened.length, ms };
        }
      } finally {
        const current = await fetchWsStatus().catch(async error => {
          await stopWs(pid);
          throw error;
        });
        if (current.running && current.pid !== pid) throw new Error("Запущен другой процесс. Подбор прерван.");
        if (current.running) {
          await stopWs(pid);
          if (measured) scores.push(measured);
        } else {
          failed++;
          lastFailure = "Движок завершился. Проверьте журнал.";
        }
      }
    }
    signal.throwIfAborted();
    if (failed === strategies.length) throw new Error(`Стратегии не запустились. ${lastFailure}`);
    const score = (result: StrategyResult) => result.opened * (3500 - result.ms);
    scores.sort((a, b) => score(b) - score(a) || b.opened - a.opened || a.ms - b.ms);
    return { top: scores.slice(0, 3), domains, failed };
  } finally {
    if (previous) await resumeSession(previous, session);
  }
}
