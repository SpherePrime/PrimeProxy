const { setTimeout: delay } = require("node:timers/promises");

function tokenIsElevated(groups) {
  const match = /\bS-1-16-(\d+)\b/.exec(groups);
  if (!match) throw new Error("Windows не вернула уровень целостности процесса.");
  return Number(match[1]) >= 12288;
}

function elevationArgs(argv, packaged, extraArgs = []) {
  const args = packaged ? ["--pb-run"] : argv.slice(1).filter((arg) => arg !== "--pb-resume-bypass");
  if (packaged && argv.includes("--pb-autostart")) args.push("--pb-autostart");
  if (packaged && (argv.includes("--minimized") || argv.includes("-m"))) args.push("--minimized");
  return [...args, "--pb-elevated", ...extraArgs];
}

async function checkHealth(base) {
  let response;
  try {
    response = await fetch(`${base}/health`, { signal: AbortSignal.timeout(800), redirect: "manual" });
    const body = await response.json();
    if (response.ok && body?.service === "primecore-server" && body.status === "ok") return true;
  } catch (error) {
    if (!response && (error.cause?.code === "ECONNREFUSED" || error.name === "TimeoutError")) return false;
  }
  throw new Error(`Порт ${new URL(base).port} занят другой программой или несовместимым ядром. Освободите порт и повторите запуск.`);
}

async function waitForCore(base, child, binary) {
  let failure;
  const onError = (error) => {
    const reason = error.code === "ENOENT" ? "Файл не найден. Переустановите PrimeBypass." : error.message;
    failure = new Error(`Не удалось запустить ядро: ${reason}\n${binary}`);
  };
  const onExit = (code, signal) => {
    failure = new Error(`Ядро завершилось при запуске (код ${code ?? signal}). Проверьте файлы приложения и доступность порта ${new URL(base).port}.`);
  };
  child?.once("error", onError);
  child?.once("exit", onExit);
  const deadline = Date.now() + 15000;
  try {
    do {
      const ready = await checkHealth(base);
      if (failure) throw failure;
      if (ready) return;
      await delay(120);
      if (failure) throw failure;
    } while (Date.now() < deadline);
    throw new Error(`Ядро не ответило за 15 секунд (${base}). Проверьте, свободен ли порт, и повторите запуск.`);
  } finally {
    child?.off("error", onError);
    child?.off("exit", onExit);
  }
}

function launchSnapshot(status, pid) {
  if (!status.running || !Number.isInteger(pid) || status.pid !== pid) {
    throw new Error("Состояние обхода изменилось. Повторите запуск.");
  }
  const { names, custom_sites, excluded_domains, system_wide, hostlist_mode, qnum, game_filter } = status;
  if (!names?.length && !custom_sites?.length) throw new Error("Нет активных профилей обхода.");
  return { names, custom_sites, excluded_domains, system_wide, hostlist_mode, qnum, game_filter };
}

async function resumeBypass(request, selection) {
  if (!selection) throw new Error("Для запуска в фоне сначала включите обход в PrimeBypass.");
  const state = await request("/api/ws/status");
  if (state.running) return;
  const started = await request("/api/ws/start", selection);
  const current = await request("/api/ws/status");
  if (!started.ok || !current.running || !started.pid || current.pid !== started.pid) {
    throw new Error("Не удалось восстановить обход. Проверьте журнал.");
  }
}

async function ensureTelegramProxy(request, localOnly = false) {
  const proxy = await request("/api/tg/proxy");
  if (proxy.running) return proxy;
  if (localOnly && proxy.host !== "127.0.0.1" && proxy.host !== "::1") {
    throw new Error("В фоне Telegram можно запускать только на локальном адресе.");
  }
  const result = await request("/api/tg/proxy/start", { host: proxy.host, port: proxy.port, domain: proxy.domain || "" });
  if (!result.running || !result.ok) throw new Error(result.error || "Прокси Telegram не запустился");
  return result;
}

module.exports = { tokenIsElevated, elevationArgs, checkHealth, waitForCore, launchSnapshot, resumeBypass, ensureTelegramProxy };
