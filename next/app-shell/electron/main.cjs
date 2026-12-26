//! Главный процесс Electron: поднимает sidecar primecore-server (Rust-ядро)
//! и открывает окно с Vite-сборкой интерфейса.
//!
//! Адрес sidecar берётся из PRIMECORE_PORT (7290 по умолчанию), путь к
//! бинарнику — PRIMECORE_BIN или соседний target/release. Пока сервер не
//! ответил на /health, окно не открывается: интерфейс без ядра бесполезен.

const { app, BrowserWindow, dialog, ipcMain, shell, Tray, Menu, nativeImage, protocol, net: electronNet } = require("electron");
const { spawn, execFile, execFileSync } = require("child_process");
const path = require("path");
const fs = require("fs");
const { writeSettings, commitSettings } = require("./settings.cjs");
const { installerMode, openInstallerWindow } = require("./installer.cjs");
const { createWarpController } = require("./warp.cjs");
const net = require("net");
const { pathToFileURL } = require("node:url");

protocol.registerSchemesAsPrivileged([
  {
    scheme: "primeproxy",
    privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true },
  },
]);
function trustedDevUrl(value) {
  if (!value || app.isPackaged) return null;
  try {
    const url = new URL(value);
    if (
      url.protocol !== "http:"
      || !["localhost", "127.0.0.1"].includes(url.hostname)
      || url.port !== "5173"
      || url.username
      || url.password
    ) return null;
    return url;
  } catch (_) {
    return null;
  }
}

function isTrustedRendererUrl(value, devOrigin) {
  try {
    const url = new URL(value);
    return (url.protocol === "primeproxy:" && url.hostname === "app" && !url.port && !url.username && !url.password)
      || Boolean(devOrigin && url.origin === devOrigin);
  } catch (_) {
    return false;
  }
}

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
// --pb-resume-bypass, и интерфейс сразу запускает движок. Отказ от запроса
// ничего не ломает — проверка, DNS и Telegram работают и без прав.

const HIGH_INTEGRITY_SID = "S-1-16-12288";
const WINDOWS_DIR = process.env.SystemRoot || "C:\\Windows";
const SYSTEM32 = path.join(WINDOWS_DIR, "System32");
const EXPLORER = path.join(WINDOWS_DIR, "explorer.exe");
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
const RESUME_BYPASS = "--pb-resume-bypass";

function relaunchElevated(extraArgs = []) {
  try {
    app.releaseSingleInstanceLock();
  } catch (_) {}
  const base = process.argv.slice(1).filter((value) => value !== AUTOSTART_FLAG && value !== RESUME_BYPASS);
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
  } catch (error) {
    app.requestSingleInstanceLock();
    console.error(`повышение прав не выполнено: ${error.message}`);
    return false;
  }
  // Новая копия ждёт освобождения порта. При отмене UAC ядро остаётся живым.
  if (sidecar) sidecar.kill();
  return true;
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
    const response = await fetch(`${BASE}/api/ws/privilege`, { signal: AbortSignal.timeout(1500) });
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

let autostartPending = process.argv.includes(RESUME_BYPASS);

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

function launchViaExplorer(url) {
  return new Promise((resolve, reject) => {
    const child = spawn(EXPLORER, [url], {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
    });
    child.once("error", reject);
    child.unref();
    setImmediate(resolve);
  });
}

async function openExternalUri(targetUrl) {
  const url = String(targetUrl || "").trim();
  if (!url) return;
  const isTelegramUri = url.startsWith("tg://");
  if (process.platform === "win32" && isTelegramUri && isElevated()) {
    try {
      await launchViaExplorer(url);
      return;
    } catch (_) {
      // Если explorer.exe недоступен — пробуем штатный вызов ниже.
    }
  }
  try {
    await shell.openExternal(url);
  } catch (err) {
    if (process.platform === "win32" && isTelegramUri) {
      await launchViaExplorer(url);
      return;
    }
    throw err;
  }
}

ipcMain.handle("files:open", async (_event, target) => {
  const str = String(target);
  if (str.startsWith("http://") || str.startsWith("https://") || str.startsWith("tg://")) {
    try {
      await openExternalUri(str);
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error: error && error.message ? error.message : "Не удалось открыть ссылку.",
      };
    }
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
  if (!relaunchElevated(options.autostart === false ? [] : [RESUME_BYPASS])) {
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
        excludeGames: Boolean(data.excludeGames),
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
    excludeGames: false,
    checkIntervalMinutes: 60,
    warpMode: "proxy",
  };
}

function saveSettings(settings) {
  try {
    writeSettings(SETTINGS_FILE, settings);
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
      timeout: 3000,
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
      if (!fs.existsSync(targetExe)) return false;
      const args = startMinimized ? `${AUTOSTART_FLAG} --minimized` : AUTOSTART_FLAG;
      const cmd = `"${targetExe}" ${args}`.trim();
      execFileSync(SCHTASKS, [
        "/create",
        "/tn", TASK_NAME,
        "/tr", cmd,
        "/sc", "onlogon",
        "/rl", "highest",
        "/f",
      ], { windowsHide: true, timeout: 5000 });
    } else {
      execFileSync(SCHTASKS, ["/delete", "/tn", TASK_NAME, "/f"], { windowsHide: true, timeout: 5000 });
    }
    return true;
  } catch (err) {
    console.error(`ошибка обновления автозапуска: ${err.message}`);
    return false;
  }
}

function currentSettings() {
  const settings = loadSettings();
  if (process.platform === "win32") {
    settings.autostart = checkScheduledAutostart();
  }
  return settings;
}

ipcMain.handle("settings:get", currentSettings);
ipcMain.handle("settings:save", (_event, patch = {}) =>
  commitSettings(currentSettings(), patch, saveSettings, syncWindowsAutostart),
);

ipcMain.handle("app:check-updates", async () => {
  return {
    ok: false,
    currentVersion: app.getVersion(),
    updateAvailable: false,
    message: "Источник обновлений PrimeBypass не настроен. Проверить версию не удалось.",
  };
});

// ---------------------------------------------------------------------------
// Cloudflare WARP bridge
// ---------------------------------------------------------------------------
let warpCachedMode = loadSettings().warpMode || "proxy";
let warpCachedConnected = false;

const warpController = createWarpController({
  execFile,
  fs,
  path,
  net,
  app,
  shell,
  corePort: PORT,
  loadSettings,
  saveSettings,
  onStateChanged: (state) => {
    warpCachedConnected = Boolean(state.connected);
    if (state.mode) warpCachedMode = state.mode;
    if (mainWindow && !mainWindow.isDestroyed()) {
      try {
        mainWindow.webContents.send("warp:status-changed", state);
      } catch (_) {}
      updateTrayMenu(mainWindow);
    }
  },
});

ipcMain.handle("warp:status", async (_event, options = {}) => {
  const s = await warpController.getStatus({
    skipTrace: Boolean(options && options.skipTrace),
  });
  const prevConnected = warpCachedConnected;
  const prevMode = warpCachedMode;
  warpCachedConnected = Boolean(s.connected);
  if (s.mode) warpCachedMode = s.mode;
  if (mainWindow && (prevConnected !== warpCachedConnected || prevMode !== warpCachedMode)) {
    updateTrayMenu(mainWindow);
  }
  return s;
});

ipcMain.handle("warp:connect", async () => {
  return await warpController.connect();
});

ipcMain.handle("warp:disconnect", async () => {
  return await warpController.disconnect();
});

ipcMain.handle("warp:set-mode", async (_event, mode) => {
  return await warpController.setMode(mode);
});

ipcMain.handle("warp:set-endpoint", async (_event, endpoint) => {
  return await warpController.setEndpoint(endpoint);
});

ipcMain.handle("warp:set-split-tunnel", async (_event, options = {}) => {
  return await warpController.setSplitTunnel(options);
});

ipcMain.handle("warp:set-protocol", async (_event, protocol) => {
  return await warpController.setProtocol(protocol);
});

ipcMain.handle("warp:register", async () => {
  return await warpController.register();
});

ipcMain.handle("warp:open-download", async () => {
  return await warpController.openDownload();
});

ipcMain.handle("warp:install", async (event) => {
  return await warpController.install((state) => {
    try {
      event.sender.send("warp:install-progress", state);
    } catch (_) {}
  });
});

let tray = null;
let trayUpdating = false;

async function ensureTelegramProxy() {
  const url = `${BASE}/api/tg/proxy`;
  const status = await fetch(url, { signal: AbortSignal.timeout(3000) });
  if (!status.ok) throw new Error(`Telegram HTTP ${status.status}`);
  const data = await status.json();
  if (data.running) return data;
  const response = await fetch(`${url}/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ host: data.host, port: data.port, domain: data.front || "" }),
    signal: AbortSignal.timeout(10000),
  });
  const result = await response.json();
  if (!response.ok || !result.running) throw new Error(result.error || "Прокси Telegram не запустился");
  return result;
}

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

    try {
      const tgRes = await fetch(`${BASE}/api/tg/proxy`, { signal: AbortSignal.timeout(800) });
      if (tgRes.ok) {
        const data = await tgRes.json();
        tgRunning = Boolean(data.running);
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
              win.webContents.send("app:start-bypass");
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
              await ensureTelegramProxy();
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
            const { link } = await ensureTelegramProxy();
            if (!link?.startsWith("tg://proxy?")) throw new Error("Нет ссылки MTProto");
            await openExternalUri(link);
          } catch (error) {
            dialog.showErrorBox("Не удалось открыть Telegram", error.message);
          }
        },
      },
      {
        label: warpCachedConnected ? "Cloudflare WARP: Включён" : "Cloudflare WARP: Отключён",
        type: "checkbox",
        checked: warpCachedConnected,
        click: async () => {
          try {
            await warpController.toggle();
          } catch (e) {
            console.error("Tray warp error:", e);
          }
          setTimeout(() => updateTrayMenu(win), 400);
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
      warpController.getStatus({ skipTrace: true }).then((s) => {
        warpCachedConnected = Boolean(s.connected);
        if (s.mode) warpCachedMode = s.mode;
        updateTrayMenu(win);
      }).catch(() => {
        updateTrayMenu(win);
      });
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
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      additionalArguments: [`--primecore-api-base=${BASE}`],
    },
  });

  mainWindow = window;
  createTray(window);

  if (!shouldStartMinimized || !tray) {
    window.once("ready-to-show", () => window.show());
    setTimeout(() => {
      if (!window.isDestroyed() && !window.isVisible() && !shouldStartMinimized) {
        window.show();
      }
    }, 150);
  }

  let hasShownTrayNotice = false;
  window.on("close", (event) => {
    if (!app.isQuitting && tray) {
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

  const devUrl = trustedDevUrl(process.env.VITE_URL);
  const devOrigin = devUrl?.origin;
  window.webContents.on("will-navigate", (event, url) => {
    if (!isTrustedRendererUrl(url, devOrigin)) event.preventDefault();
  });
  window.webContents.on("will-redirect", (event, url) => {
    if (!isTrustedRendererUrl(url, devOrigin)) event.preventDefault();
  });
  window.webContents.setWindowOpenHandler(({ url }) => {
    if (/^tg:\/\//.test(url)) {
      void openExternalUri(url).catch((error) => console.error(`Не удалось открыть Telegram: ${error.message}`));
    } else if (/^https?:\/\//.test(url)) {
      void shell.openExternal(url).catch((error) => console.error(`Не удалось открыть ссылку: ${error.message}`));
    }
    return { action: "deny" };
  });

  // В dev грузим только локальный Vite, в сборке — файлы через отдельный origin.
  if (devUrl) {
    window.loadURL(devUrl.href);
  } else {
    window.loadURL("primeproxy://app/index.html");
  }

}

app.whenReady().then(async () => {
  const setupMode = installerMode();
  if (setupMode) {
    openInstallerWindow(setupMode);
    return;
  }

  const distPath = path.resolve(__dirname, "..", "dist");
  protocol.handle("primeproxy", (request) => {
    const requestUrl = new URL(request.url);
    if (requestUrl.hostname !== "app" || requestUrl.port || requestUrl.username || requestUrl.password) {
      return new Response("Not found", { status: 404 });
    }
    const resource = decodeURIComponent(requestUrl.pathname.slice(1)) || "index.html";
    const filePath = path.resolve(distPath, resource);
    if (filePath !== distPath && !filePath.startsWith(`${distPath}${path.sep}`)) {
      return new Response("Not found", { status: 404 });
    }
    return electronNet.fetch(pathToFileURL(filePath).href);
  });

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

  appSessionStarted = true;
  if (!(await waitHealth())) console.warn("primecore-server не ответил на /health вовремя");
  if (app.isQuitting) return;
  createWindow();

  // Автозапуск сервисов согласно настройкам пользователя
  const settings = loadSettings();
  if (settings.autoWarp && warpController.findWarpCli()) {
    const targetMode = settings.warpMode || "proxy";
    warpController
      .setMode(targetMode)
      .then((res) => {
        if (res && res.ok) return warpController.connect();
        return null;
      })
      .catch(() => undefined);
  } else {
    warpController.getStatus({ skipTrace: true, notify: true }).catch(() => undefined);
  }

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

async function stopEngine() {
  await Promise.all(
    ["/api/ws/stop", "/api/tg/proxy/stop", "/api/warp/tunnel/stop"].map(async (route) => {
      try {
        const response = await fetch(`${BASE}${route}`, {
          method: "POST",
          signal: AbortSignal.timeout(4000),
        });
        if (!response.ok) console.warn(`Не удалось остановить сервис ${route}: HTTP ${response.status}`);
      } catch (error) {
        console.warn(`Не удалось остановить сервис ${route}: ${error.message}`);
      }
    }),
  );
}

let quitting = false;
let appSessionStarted = false;

app.on("before-quit", (event) => {
  app.isQuitting = true;
  if (quitting || !appSessionStarted) return;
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
