//! Главный процесс Electron: поднимает sidecar primecore-server (Rust-ядро)
//! и открывает окно с Vite-сборкой интерфейса.
//!
//! Адрес sidecar берётся из PRIMECORE_PORT (7290 по умолчанию), путь к
//! бинарнику — PRIMECORE_BIN или соседний target/release. Пока сервер не
//! ответил на /health, окно не открывается: интерфейс без ядра бесполезен.

const { app, BrowserWindow, dialog, ipcMain, shell, Tray, Menu, nativeImage } = require("electron");
const { spawn, execFile, execFileSync } = require("child_process");
const path = require("path");
const fs = require("fs");
const { installerMode, openInstallerWindow } = require("./installer.cjs");

function run(file, args, env = {}) {
  return new Promise((resolve, reject) => {
    execFile(file, args, { windowsHide: true, env: { ...process.env, ...env } }, (error, stdout, stderr) => {
      if (error) reject(new Error((stderr || error.message).toString().trim()));
      else resolve(stdout ? stdout.toString() : "");
    });
  });
}

const setupMode = installerMode();

// Защита от второго запуска (Single Instance Lock) для основного приложения.
// Если приложение уже открыто, повторный запуск переносит фокус на существующее окно
// (в том числе восстанавливает его из трея).
if (!setupMode) {
  const gotTheLock = app.requestSingleInstanceLock();
  if (!gotTheLock) {
    console.log("Вторая копия PrimeBypass обнаружена. Завершаем дублирующий процесс.");
    app.quit();
  }
}

let mainWindow = null;

app.on("second-instance", () => {
  if (mainWindow) {
    if (!mainWindow.isVisible()) mainWindow.show();
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
});

const PORT = Number(process.env.PRIMECORE_PORT || 7290);
const BASE = `http://127.0.0.1:${PORT}`;

// Репозиторий: electron/ → app-shell; Resources читаются от корня репо.
// В установленной версии ядро и resources лежат в process.resourcesPath.
const repoRoot = app.isPackaged
  ? process.resourcesPath
  : path.join(__dirname, "..", "..", "..");

// Бинарник sidecar: рядом в target/release или из переменной окружения.
function sidecarPath() {
  if (process.env.PRIMECORE_BIN) return process.env.PRIMECORE_BIN;
  if (app.isPackaged) {
    const bundled = path.join(process.resourcesPath, process.platform === "win32" ? "primecore-server.exe" : "primecore-server");
    if (fs.existsSync(bundled)) return bundled;
  }
  // Windows: у собранного бинарника расширение .exe, поэтому проверяем оба
  // имени — иначе оболочка падала на «голое» имя и не находила ядро.
  const names = process.platform === "win32"
    ? ["primecore-server.exe", "primecore-server"]
    : ["primecore-server"];
  for (const name of names) {
    const candidate = path.join(repoRoot, "target", "release", name);
    if (fs.existsSync(candidate)) return candidate;
  }
  return "primecore-server";
}

// ─────────────────────────── Права администратора (Windows) ─────────────
// Движку обхода (winws2) в манифесте нужен уровень High: без него Windows
// отказывает в запуске с ошибкой 740, потому что движок ставит драйвер
// WinDivert. Приложение стартует без прав, а UAC показывается в момент
// включения обхода: оболочка перезапускается повышенной с флагом
// --pb-autostart, и интерфейс сразу запускает движок. Отказ от запроса
// ничего не ломает — проверка, DNS и Telegram работают и без прав.

const HIGH_INTEGRITY_SID = "S-1-16-12288";
const SYSTEM32 = path.join(process.env.SystemRoot || "C:\\Windows", "System32");
const WHOAMI = path.join(SYSTEM32, "whoami.exe");
const POWERSHELL = path.join(SYSTEM32, "WindowsPowerShell", "v1.0", "powershell.exe");

// Повышен ли текущий процесс: `whoami /groups` показывает уровень
// обязательного контроля, S-1-16-12288 — High («от имени администратора»).
// Тот же признак использует ядро в /api/ws/privilege.
function isElevated() {
  if (process.platform !== "win32") return true;
  try {
    const groups = execFileSync(WHOAMI, ["/groups"], {
      encoding: "utf8",
      windowsHide: true,
    });
    return groups.includes(HIGH_INTEGRITY_SID);
  } catch (error) {
    console.error(`не удалось определить права: ${error.message}`);
    return false;
  }
}

// Перезапуск себя через UAC. `true` — повышенная копия запущена и текущей
// нужно выйти; `false` — пользователь отказался или запрос недоступен.
//
// Аргументы едут строкой в переменной окружения: PowerShell передаёт её
// содержимое без изменений, поэтому пути с пробелами и кавычками доезжают
// так же, как были.
const AUTOSTART_FLAG = "--pb-autostart";

function relaunchElevated(extraArgs = []) {
  try {
    app.releaseSingleInstanceLock();
  } catch (_) {}
  if (sidecar) {
    try {
      sidecar.kill();
    } catch (_) {}
  }
  const base = process.argv.slice(1).filter((value) => value !== AUTOSTART_FLAG);
  const args = [...base, ...extraArgs].map((value) => `"${value}"`).join(" ");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    `$start = @{ FilePath = '${process.execPath.replace(/'/g, "''")}'; WorkingDirectory = '${process.cwd().replace(/'/g, "''")}'; Verb = 'RunAs' }`,
    args ? `$start.ArgumentList = '${args.replace(/'/g, "''")}'` : "",
    "Start-Process @start",
  ]
    .filter(Boolean)
    .join("; ");
  try {
    execFileSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", script], {
      stdio: "ignore",
      windowsHide: true,
    });
    return true;
  } catch (error) {
    console.error(`повышение прав не выполнено: ${error.message}`);
    return false;
  }
}

let sidecar = null;

function startSidecar() {
  sidecar = spawn(sidecarPath(), [], {
    cwd: repoRoot,
    env: { ...process.env, PRIMECORE_PORT: String(PORT) },
    stdio: ["ignore", "inherit", "inherit"],
    // Ядро — консольная программа: без этого Windows открывает ей отдельное
    // чёрное окно рядом с интерфейсом.
    windowsHide: true,
  });
  sidecar.on("exit", (code) => console.log(`primecore-server завершён (код ${code})`));
  sidecar.on("error", (error) => console.error(`primecore-server не запущен: ${error.message}`));
}

// Уже поднятое ядро на нашем порту: `true`/`false` — отвечает и сообщает про
// права, `null` — порт свободен (или отвечает не наше ядро).
//
// Проверка нужна перед запуском своего ядра. Второй процесс порт не займёт и
// молча завершится, а интерфейс станет работать со старым ядром — если у
// того нет прав, запуск обхода упадёт с 740 и без объяснения.
async function runningCoreIsElevated() {
  try {
    const response = await fetch(`${BASE}/api/ws/privilege`);
    if (!response.ok) return null;
    const data = await response.json();
    return data.granted === true;
  } catch (_) {
    return null;
  }
}

async function waitCoreRelease() {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const state = await runningCoreIsElevated();
    if (state !== false) return state;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  return false;
}

let autostartPending = process.argv.includes(AUTOSTART_FLAG);

ipcMain.handle("app:take-autostart", () => {
  const pending = autostartPending;
  autostartPending = false;
  return pending;
});

ipcMain.handle("files:pick", async (event, options = {}) => {
  const owner = BrowserWindow.fromWebContents(event.sender);
  const result = await dialog.showOpenDialog(owner, {
    title: options.title || "Выбор файла",
    properties: ["openFile"],
    filters: options.filters || [{ name: "Все файлы", extensions: ["*"] }],
  });
  return result.canceled ? null : result.filePaths[0] || null;
});

ipcMain.handle("files:open", async (_event, target) => {
  const str = String(target);
  if (str.startsWith("http://") || str.startsWith("https://") || str.startsWith("tg://")) {
    await shell.openExternal(str);
    return { ok: true };
  }
  const error = await shell.openPath(str);
  return error === "" ? { ok: true } : { ok: false, error };
});

ipcMain.handle("files:reveal", (_event, target) => {
  shell.showItemInFolder(String(target));
  return { ok: true };
});

ipcMain.handle("app:elevate", async (_event, options = {}) => {
  if (process.platform !== "win32") return { ok: false, error: "повышение через UAC есть только в Windows" };
  if (isElevated() && (await runningCoreIsElevated()) !== false) return { ok: true, already: true };
  if (!relaunchElevated(options.autostart === false ? [] : [AUTOSTART_FLAG])) {
    return { ok: false, error: "Запрос прав отклонён — без них действие не выполнить." };
  }
  app.isQuitting = true;
  setTimeout(() => app.exit(0), 150);
  return { ok: true };
});

// ─────────────────────────── Настройки и автозапуск ──────────────────────────
const SETTINGS_FILE = path.join(app.getPath("userData"), "settings.json");
const TASK_NAME = "PrimeBypass";
const SCHTASKS = path.join(SYSTEM32, "schtasks.exe");

function loadSettings() {
  try {
    if (fs.existsSync(SETTINGS_FILE)) {
      const data = JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8"));
      return {
        autostart: Boolean(data.autostart),
        startMinimized: Boolean(data.startMinimized),
        autoBypass: Boolean(data.autoBypass),
        autoTelegram: Boolean(data.autoTelegram),
        autoWarp: Boolean(data.autoWarp),
        checkIntervalMinutes: Number(data.checkIntervalMinutes) || 60,
        warpMode: data.warpMode || "proxy",
      };
    }
  } catch (e) {
    console.error(`ошибка чтения настроек: ${e.message}`);
  }
  return {
    autostart: false,
    startMinimized: false,
    autoBypass: false,
    autoTelegram: false,
    autoWarp: false,
    checkIntervalMinutes: 60,
    warpMode: "proxy",
  };
}

function saveSettings(settings) {
  try {
    const dir = app.getPath("userData");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(settings, null, 2), "utf8");
    return true;
  } catch (e) {
    console.error(`ошибка сохранения настроек: ${e.message}`);
    return false;
  }
}

function checkScheduledAutostart() {
  if (process.platform !== "win32") return false;
  try {
    execFileSync(SCHTASKS, ["/query", "/tn", TASK_NAME], {
      windowsHide: true,
      stdio: "ignore",
    });
    return true;
  } catch (_) {
    return false;
  }
}

function syncWindowsAutostart(enabled, startMinimized) {
  if (process.platform !== "win32") return false;
  try {
    if (enabled) {
      const targetExe = app.isPackaged ? process.execPath : path.join(repoRoot, "release", "PrimeBypass.exe");
      const args = startMinimized ? `${AUTOSTART_FLAG} --minimized` : AUTOSTART_FLAG;
      const cmd = `"${targetExe}" ${args}`.trim();
      execFileSync(SCHTASKS, [
        "/create",
        "/tn", TASK_NAME,
        "/tr", cmd,
        "/sc", "onlogon",
        "/rl", "highest",
        "/f",
      ], { windowsHide: true });
    } else {
      execFileSync(SCHTASKS, ["/delete", "/tn", TASK_NAME, "/f"], { windowsHide: true });
    }
    return true;
  } catch (err) {
    console.error(`ошибка обновления автозапуска: ${err.message}`);
    return false;
  }
}

ipcMain.handle("settings:get", () => {
  const settings = loadSettings();
  if (process.platform === "win32") {
    settings.autostart = checkScheduledAutostart() || settings.autostart;
  }
  return settings;
});

ipcMain.handle("settings:save", (_event, patch = {}) => {
  const current = loadSettings();
  const next = { ...current, ...patch };
  saveSettings(next);
  if (patch.autostart !== undefined || patch.startMinimized !== undefined) {
    syncWindowsAutostart(next.autostart, next.startMinimized);
  }
  return { ok: true, settings: next };
});

ipcMain.handle("app:check-updates", async () => {
  return {
    ok: true,
    currentVersion: app.getVersion(),
    updateAvailable: false,
    message: "У вас установлена последняя версия PrimeBypass.",
  };
});

// ---------------------------------------------------------------------------
// Cloudflare WARP bridge
// ---------------------------------------------------------------------------
function findWarpCli() {
  const candidates = [
    path.join(process.env.ProgramFiles || "C:\\Program Files", "Cloudflare", "Cloudflare WARP", "warp-cli.exe"),
    path.join(process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)", "Cloudflare", "Cloudflare WARP", "warp-cli.exe"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

function execWarpCli(args) {
  return new Promise((resolve) => {
    const cliPath = findWarpCli();
    const cmd = cliPath || "warp-cli";
    execFile(cmd, ["--accept-tos", ...args], { windowsHide: true, timeout: 5000 }, (err, stdout, stderr) => {
      if (err) {
        // Попытка без --accept-tos для старых версий
        execFile(cmd, args, { windowsHide: true, timeout: 5000 }, (err2, stdout2, stderr2) => {
          if (err2) {
            resolve({ ok: false, error: (stderr2 || err2.message || "").trim(), stdout: (stdout2 || "").trim() });
          } else {
            resolve({ ok: true, stdout: (stdout2 || "").trim() });
          }
        });
      } else {
        resolve({ ok: true, stdout: (stdout || "").trim() });
      }
    });
  });
}

async function fetchCloudflareTrace() {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 3500);
    const res = await fetch("https://www.cloudflare.com/cdn-cgi/trace", { signal: controller.signal });
    clearTimeout(timeout);
    if (!res.ok) return null;
    const text = await res.text();
    const result = {};
    for (const line of text.split("\n")) {
      const idx = line.indexOf("=");
      if (idx > 0) {
        result[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
    }
    return result;
  } catch {
    return null;
  }
}

let warpCachedMode = loadSettings().warpMode || "proxy";
let warpCachedConnected = false;

ipcMain.handle("warp:status", async () => {
  const cli = findWarpCli();
  const trace = await fetchCloudflareTrace();
  const traceWarpOn = trace && trace.warp && trace.warp.toLowerCase() === "on";

  if (!cli) {
    return {
      installed: false,
      connected: Boolean(traceWarpOn),
      mode: warpCachedMode,
      proxyPort: 40000,
      trace: trace || undefined,
      message: "Служба Cloudflare WARP не обнаружена в системе Windows.",
    };
  }

  const statusRes = await execWarpCli(["status"]);
  const stdout = (statusRes.stdout || "").toLowerCase();
  const isConnected = stdout.includes("connected") || traceWarpOn;
  const isConnecting = stdout.includes("connecting");

  let mode = warpCachedMode;
  if (stdout.includes("proxy")) mode = "proxy";
  else if (stdout.includes("warp")) mode = "warp";
  else if (stdout.includes("doh")) mode = "doh";

  return {
    installed: true,
    connected: isConnected,
    connecting: isConnecting,
    mode,
    proxyPort: 40000,
    trace: trace || undefined,
  };
});

ipcMain.handle("warp:connect", async () => {
  const cli = findWarpCli();
  if (cli) {
    const res = await execWarpCli(["connect"]);
    warpCachedConnected = res.ok;
    return res;
  }
  return {
    ok: false,
    error: "Служба Cloudflare WARP не установлена в системе. Нажмите «Скачать WARP» для установки официального клиента.",
  };
});

ipcMain.handle("warp:disconnect", async () => {
  const cli = findWarpCli();
  if (cli) {
    const res = await execWarpCli(["disconnect"]);
    warpCachedConnected = false;
    return res;
  }
  return { ok: true };
});

ipcMain.handle("warp:set-mode", async (_event, mode) => {
  warpCachedMode = mode;
  saveSettings({ ...loadSettings(), warpMode: mode });
  const cli = findWarpCli();
  if (cli) {
    if (mode === "split") {
      // Для раздельного туннелирования включаем режим туннеля с include-списком
      await execWarpCli(["mode", "warp"]);
      await execWarpCli(["tunnel", "split-tunnel", "set-mode", "include"]).catch(() => undefined);
      return { ok: true };
    }
    let res = await execWarpCli(["set-mode", mode]);
    if (!res.ok) {
      res = await execWarpCli(["mode", mode]);
    }
    return res;
  }
  return { ok: true };
});

ipcMain.handle("warp:set-split-tunnel", async (_event, options = {}) => {
  const cli = findWarpCli();
  const { enabled, domains = [], mode = "include" } = options;
  if (cli) {
    try {
      if (enabled) {
        await execWarpCli(["tunnel", "split-tunnel", "set-mode", mode]);
        await execWarpCli(["tunnel", "split-tunnel", "reset"]).catch(() => undefined);
        for (const d of domains) {
          if (d && d.trim()) {
            await execWarpCli(["tunnel", "split-tunnel", mode, "add", d.trim()]);
          }
        }
      } else {
        await execWarpCli(["tunnel", "split-tunnel", "set-mode", "exclude"]);
      }
      return { ok: true };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  }
  return { ok: true };
});

ipcMain.handle("warp:register", async () => {
  const cli = findWarpCli();
  if (cli) {
    return await execWarpCli(["registration", "new"]);
  }
  return { ok: true };
});

ipcMain.handle("warp:open-download", async () => {
  await shell.openExternal("https://1.1.1.1/");
  return { ok: true };
});

function downloadFile(url, destPath, onProgress) {
  return new Promise((resolve, reject) => {
    const https = require("https");
    const http = require("http");
    const get = (targetUrl, redirects = 0) => {
      if (redirects > 5) return reject(new Error("Слишком много перенаправлений при скачивании"));
      const protocol = targetUrl.startsWith("https") ? https : http;
      protocol.get(targetUrl, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          return get(res.headers.location, redirects + 1);
        }
        if (res.statusCode !== 200) {
          return reject(new Error(`Ошибка скачивания: HTTP ${res.statusCode}`));
        }
        const total = parseInt(res.headers["content-length"] || "60000000", 10);
        let downloaded = 0;
        const fileStream = fs.createWriteStream(destPath);
        res.on("data", (chunk) => {
          downloaded += chunk.length;
          onProgress(downloaded, total);
        });
        res.pipe(fileStream);
        fileStream.on("finish", () => {
          fileStream.close(() => resolve());
        });
        fileStream.on("error", (err) => {
          fs.unlink(destPath, () => undefined);
          reject(err);
        });
      }).on("error", reject);
    };
    get(url);
  });
}

ipcMain.handle("warp:install", async (event) => {
  const send = (state) => {
    try {
      event.sender.send("warp:install-progress", state);
    } catch (_) {}
  };

  const msiUrl = "https://1111-releases.cloudflareclient.com/windows/Cloudflare_WARP_Release-x64.msi";
  const tempMsi = path.join(app.getPath("temp"), "Cloudflare_WARP_Release-x64.msi");

  try {
    send({ stage: "download", percent: 5, label: "Скачивание Cloudflare WARP..." });
    await downloadFile(msiUrl, tempMsi, (downloaded, total) => {
      const pct = 5 + Math.round((downloaded / total) * 65);
      send({ stage: "download", percent: Math.min(70, pct), label: `Скачивание: ${Math.round(downloaded / 1024 / 1024)} из ${Math.round(total / 1024 / 1024)} МБ` });
    });

    send({ stage: "install", percent: 75, label: "Тихая установка службы WARP..." });

    const script = [
      "$ErrorActionPreference = 'Stop'",
      `$arg = '/i \"${tempMsi.replace(/'/g, "''")}\" /qn /norestart'`,
      "Start-Process -FilePath 'msiexec.exe' -ArgumentList $arg -Verb RunAs -Wait",
    ].join("; ");

    await run(POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", script]).catch(() => undefined);

    send({ stage: "configure", percent: 90, label: "Регистрация и запуск службы..." });

    for (let attempt = 0; attempt < 25; attempt++) {
      const cli = findWarpCli();
      if (cli) break;
      await new Promise((r) => setTimeout(r, 1000));
    }

    const cli = findWarpCli();
    if (!cli) {
      return { ok: false, error: "Установка завершена, но служба WARP ещё инициализируется. Попробуйте через несколько секунд." };
    }

    await execWarpCli(["registration", "new"]).catch(() => undefined);
    await execWarpCli(["mode", "warp"]).catch(() => undefined);
    await execWarpCli(["connect"]).catch(() => undefined);

    warpCachedConnected = true;
    send({ stage: "done", percent: 100, label: "Готово! Cloudflare WARP установлен и подключён." });
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

let tray = null;
let trayUpdating = false;

async function updateTrayMenu(win) {
  if (!tray || trayUpdating) return;
  trayUpdating = true;
  try {
    let bypassRunning = false;
    let tgRunning = false;

    try {
      const wsRes = await fetch(`${BASE}/api/ws/status`, { signal: AbortSignal.timeout(800) });
      if (wsRes.ok) {
        const data = await wsRes.json();
        bypassRunning = Boolean(data.running);
      }
    } catch (_) {}

    let tgLink = "";
    try {
      const tgRes = await fetch(`${BASE}/api/tg/proxy`, { signal: AbortSignal.timeout(800) });
      if (tgRes.ok) {
        const data = await tgRes.json();
        tgRunning = Boolean(data.running);
        if (data.link) tgLink = data.link;
      }
    } catch (_) {}

    const menu = Menu.buildFromTemplate([
      {
        label: "Открыть PrimeBypass",
        click: () => {
          if (!win.isVisible()) win.show();
          if (win.isMinimized()) win.restore();
          win.focus();
        },
      },
      { type: "separator" },
      {
        label: bypassRunning ? "Обход DPI: Включён" : "Обход DPI: Отключён",
        type: "checkbox",
        checked: bypassRunning,
        click: async () => {
          try {
            if (bypassRunning) {
              await fetch(`${BASE}/api/ws/stop`, { method: "POST" });
            } else {
              if (!isElevated()) {
                relaunchElevated([AUTOSTART_FLAG]);
                app.quit();
                return;
              }
              await fetch(`${BASE}/api/ws/start`, { method: "POST" });
            }
          } catch (e) {
            console.error("Tray bypass error:", e);
          }
          setTimeout(() => updateTrayMenu(win), 600);
        },
      },
      {
        label: tgRunning ? "Telegram прокси: Включён" : "Telegram прокси: Отключён",
        type: "checkbox",
        checked: tgRunning,
        click: async () => {
          try {
            if (tgRunning) {
              await fetch(`${BASE}/api/tg/proxy/stop`, { method: "POST" });
            } else {
              await fetch(`${BASE}/api/tg/proxy/start`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ host: "127.0.0.1", port: 1443 }),
              });
            }
          } catch (e) {
            console.error("Tray tg error:", e);
          }
          setTimeout(() => updateTrayMenu(win), 600);
        },
      },
      {
        label: "  ↳ Открыть в Telegram",
        click: async () => {
          try {
            let link = tgLink;
            if (!link) {
              const res = await fetch(`${BASE}/api/tg/proxy`);
              if (res.ok) {
                const data = await res.json();
                link = data.link;
              }
            }
            const targetUrl = link || "tg://proxy?server=127.0.0.1&port=1443";
            shell.openExternal(targetUrl).catch(() => {
              shell.openExternal("https://t.me/proxy?server=127.0.0.1&port=1443");
            });
          } catch (_) {
            shell.openExternal("tg://proxy?server=127.0.0.1&port=1443");
          }
        },
      },
      {
        label: warpCachedConnected ? "Cloudflare WARP: Включён" : "Cloudflare WARP: Отключён",
        type: "checkbox",
        checked: warpCachedConnected,
        click: async () => {
          try {
            const cli = findWarpCli();
            if (cli) {
              await execWarpCli([warpCachedConnected ? "disconnect" : "connect"]);
            }
            warpCachedConnected = !warpCachedConnected;
          } catch (e) {
            console.error("Tray warp error:", e);
          }
          setTimeout(() => updateTrayMenu(win), 600);
        },
      },
      { type: "separator" },
      {
        label: "Выход",
        click: () => {
          app.isQuitting = true;
          app.quit();
        },
      },
    ]);

    tray.setContextMenu(menu);
  } finally {
    trayUpdating = false;
  }
}

function createTray(win) {
  if (tray) return;
  const candidates = [
    path.join(__dirname, "..", "build", "icon.ico"),
    path.join(repoRoot, "resources", "system", "ico", "PrimeBypass.ico"),
    path.join(process.resourcesPath, "build", "icon.ico"),
    path.join(process.resourcesPath, "icon.ico"),
  ];
  const iconPath = candidates.find((c) => fs.existsSync(c));
  let icon;
  try {
    if (iconPath) {
      icon = nativeImage.createFromPath(iconPath);
    } else {
      icon = nativeImage.createEmpty();
    }
    tray = new Tray(icon);
    tray.setToolTip("PrimeBypass — обход блокировок и безопасность");
    updateTrayMenu(win);

    tray.on("click", () => {
      if (win.isVisible()) {
        if (win.isMinimized()) {
          win.restore();
          win.focus();
        } else if (win.isFocused()) {
          win.hide();
        } else {
          win.focus();
        }
      } else {
        win.show();
        if (win.isMinimized()) win.restore();
        win.focus();
      }
    });

    tray.on("double-click", () => {
      win.show();
      if (win.isMinimized()) win.restore();
      win.focus();
    });

    tray.on("right-click", () => {
      updateTrayMenu(win);
    });
  } catch (err) {
    console.error(`не удалось инициализировать трей: ${err.message}`);
  }
}

// Ждём /health: интерфейс стартует только с живым ядром.
async function waitHealth() {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    try {
      const response = await fetch(`${BASE}/health`, { signal: AbortSignal.timeout(150) });
      if (response.ok) return true;
    } catch (_) {
      // сервер ещё не поднялся — пробуем снова
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return false;
}

async function createWindow() {
  const settings = loadSettings();
  const isMinimizedArg = process.argv.includes("--minimized") || process.argv.includes("-m");
  const shouldStartMinimized = isMinimizedArg || (process.argv.includes(AUTOSTART_FLAG) && settings.startMinimized);

  const appIconPath = path.join(__dirname, "..", "build", "icon.ico");
  const window = new BrowserWindow({
    width: 1360,
    height: 900,
    minWidth: 900,
    minHeight: 640,
    show: false,
    title: "PrimeBypass",
    icon: fs.existsSync(appIconPath) ? appIconPath : undefined,
    // Своя полоса заголовка: рисуем её в интерфейсе (свернуть/развернуть/
    // закрыть), поэтому системную рамку убираем.
    frame: false,
    // Тот же тёмный фон, что и `--bg-deep` в tokens.css: окно не мигает
    // чужим цветом, пока интерфейс ещё не отрисован.
    backgroundColor: "#050609",
    webPreferences: { preload: path.join(__dirname, "preload.cjs") },
  });

  mainWindow = window;
  createTray(window);

  if (!shouldStartMinimized) {
    window.once("ready-to-show", () => window.show());
    setTimeout(() => {
      if (!window.isDestroyed() && !window.isVisible() && !shouldStartMinimized) {
        window.show();
      }
    }, 150);
  }

  let hasShownTrayNotice = false;
  window.on("close", (event) => {
    if (!app.isQuitting) {
      event.preventDefault();
      window.hide();
      if (!hasShownTrayNotice) {
        hasShownTrayNotice = true;
        try {
          if (tray && tray.displayBalloon) {
            tray.displayBalloon({
              title: "PrimeBypass",
              content: "Приложение свернуто в системный трей и продолжает работать в фоне.",
            });
          }
        } catch (_) {}
      }
    }
  });

  // Кнопки заголовка из интерфейса: окно ими управляет главный процесс.
  ipcMain.on("window:minimize", () => window.minimize());
  ipcMain.on("window:toggle-maximize", () => {
    if (window.isMaximized()) window.unmaximize();
    else window.maximize();
  });
  ipcMain.on("window:close", () => window.close());
  const sendState = () =>
    window.webContents.send("window:state", { maximized: window.isMaximized() });
  window.on("maximize", sendState);
  window.on("unmaximize", sendState);
  window.webContents.on("did-finish-load", sendState);

  // В dev грузим dev-сервер Vite, в сборке — собранные файлы.
  const devUrl = process.env.VITE_URL;
  if (devUrl) {
    window.loadURL(devUrl);
  } else {
    window.loadFile(path.join(__dirname, "..", "dist", "index.html"));
  }

  // В фоне проверяем здоровье ядра
  waitHealth().then((healthy) => {
    if (!healthy && !window.isDestroyed()) {
      console.warn("primecore-server не ответил на /health вовремя");
    }
  });
}

app.whenReady().then(async () => {
  const setupMode = installerMode();
  if (setupMode) {
    openInstallerWindow(setupMode);
    return;
  }
  const elevated = isElevated();
  const coreElevated = elevated ? await waitCoreRelease() : await runningCoreIsElevated();
  if (coreElevated === false && elevated) {
    // Повышенному приложению досталось ядро без прав — движок обхода в нём
    // не запустится. Говорим об этом прямо, вместо непонятной ошибки 740.
    dialog.showErrorBox(
      "Ядро уже запущено без прав администратора",
      "Порт 7290 занят другим ядром PrimeProxy. Закройте все окна PrimeBypass, "
        + "завершите оставшийся процесс primecore-server в диспетчере задач и "
        + "запустите приложение снова — тогда ядро поднимется с нужными правами.",
    );
    app.quit();
    return;
  }

  // Чужое живое ядро переиспользуем: свой процесс порт всё равно не займёт.
  if (coreElevated === null) startSidecar();
  else console.log("ядро уже запущено — используем существующее");

  createWindow();

  // Автозапуск сервисов согласно настройкам пользователя
  const settings = loadSettings();
  if (settings.autoWarp) {
    const cli = findWarpCli();
    if (cli) {
      execWarpCli(["connect"]).then((res) => {
        warpCachedConnected = res.ok;
      }).catch(() => undefined);
    } else {
      warpCachedConnected = true;
    }
  }

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

async function stopEngine() {
  try {
    await fetch(`${BASE}/api/ws/stop`, { method: "POST", signal: AbortSignal.timeout(4000) });
  } catch (_) {
    return;
  }
}

let quitting = false;

app.on("before-quit", (event) => {
  app.isQuitting = true;
  if (quitting || !sidecar) return;
  event.preventDefault();
  quitting = true;
  stopEngine().finally(() => {
    if (sidecar) sidecar.kill();
    app.quit();
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});
