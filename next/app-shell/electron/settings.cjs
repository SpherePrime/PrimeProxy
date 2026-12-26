const fs = require("node:fs");
const path = require("node:path");

function writeSettings(file, settings) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = file + "." + process.pid + ".tmp";
  try {
    fs.writeFileSync(temp, JSON.stringify(settings, null, 2), "utf8");
    fs.renameSync(temp, file);
  } finally {
    fs.rmSync(temp, { force: true });
  }
}

function commitSettings(current, patch, save, schedule) {
  const next = { ...current, ...patch };
  const needsElevation = settings => !settings.startMinimized || Boolean(settings.autoBypass || settings.autoWarp);
  const needsTask = current.autostart !== next.autostart ||
    (next.autostart && (current.startMinimized !== next.startMinimized || needsElevation(current) !== needsElevation(next)));
  if (!save(next)) return { ok: false, settings: current, error: "Не удалось записать настройки." };
  if (needsTask && !schedule(next.autostart, next.startMinimized, needsElevation(next))) {
    const restored = save(current);
    return {
      ok: false,
      settings: restored ? current : next,
      error: restored
        ? "Планировщик Windows отклонил изменение. Проверьте права администратора."
        : "Не удалось обновить автозапуск и восстановить файл настроек.",
    };
  }
  return { ok: true, settings: next };
}

module.exports = { writeSettings, commitSettings };
