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

module.exports = { tokenIsElevated, elevationArgs, checkHealth, waitForCore };
