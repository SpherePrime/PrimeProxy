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
const { tokenIsElevated, elevationArgs, checkHealth, waitForCore, launchSnapshot, resumeBypass, ensureTelegramProxy } = require("./startup.cjs");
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

let backgroundStarted = false;
let windowRequested = false;

function showMain() {
  windowRequested = true;
  if (!mainWindow && appSessionStarted) {
    void createWindow().catch(startupFailed);
  } else if (mainWindow) {
    if (!mainWindow.isVisible()) mainWindow.show();
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
}
app.on("second-instance", showMain);

const PORT = Number(process.env.PRIMECORE_PORT || 7290);
const BASE = `http://127.0.0.1:${PORT}`;

// Репозиторий: electron/ → app-shell; Resources читаются от корня репо.
// В установленной версии ядро и resources лежат в process.resourcesPath.
const repoRoot = app.isPackaged
  ? process.resourcesPath
  : path.join(__dirname, "..", "..", "..");

// Бинарник sidecar: рядом в target/release или из переменной окружения.
function sidecarPath() {
  if (app.isPackaged) return path.join(process.resourcesPath, process.platform === "win32" ? "primecore-server.exe" : "primecore-server");
  if (process.env.PRIMECORE_BIN) return process.env.PRIMECORE_BIN;
  // Windows: у собранного бинарника расширение .exe, поэтому проверяем оба
  // имени — иначе оболочка падала на «голое» имя и не находила ядро.
  const names = process.platform === "win32"
    ? ["primecore-server.exe", "primecore-server"]
    : ["primecore-server"];
  for (const name of names) {
    const candidate = path.join(repoRoot, "target", "release", name);
    if (fs.existsSync(candidate)) return candidate;
  }
  return path.join(repoRoot, "target", "release", names[0]);
}

// ─────────────────────────── Права администратора (Windows) ─────────────
// Установленная оболочка запрашивает UAC до запуска ядра. При отказе
// доступны непривилегированные функции, повторный запрос — по кнопке.

const WINDOWS_DIR = process.env.SystemRoot || "C:\\Windows";
const SYSTEM32 = path.join(WINDOWS_DIR, "System32");
const WHOAMI = path.join(SYSTEM32, "whoami.exe");
const POWERSHELL = path.join(SYSTEM32, "WindowsPowerShell", "v1.0", "powershell.exe");

function isElevated() {
  if (process.platform !== "win32") return true;
  const options = { encoding: "utf8", windowsHide: true, timeout: 5000 };
  try {
    return tokenIsElevated(execFileSync(WHOAMI, ["/groups", "/fo", "csv", "/nh"], options));
  } catch (error) {
    console.warn(`whoami: ${error.message}`);
    const script = "$p = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()); $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)";
    const result = execFileSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", script], options).trim();
    if (!/^(True|False)$/i.test(result)) throw new Error("Windows не подтвердила уровень прав процесса.");
    return result.toLowerCase() === "true";
  }
}

const AUTOSTART_FLAG = "--pb-autostart";
const RESUME_BYPASS = "--pb-resume-bypass";

function relaunchElevated(extraArgs = []) {
  app.releaseSingleInstanceLock();
  const args = elevationArgs(appSessionStarted && app.isPackaged ? [process.execPath] : process.argv, app.isPackaged, extraArgs).map((value) => `"${value}"`).join(" ");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    `$start = @{ FilePath = '${process.execPath.replace(/'/g, "''")}'; WorkingDirectory = '${(app.isPackaged ? path.dirname(process.execPath) : process.cwd()).replace(/'/g, "''")}'; Verb = 'RunAs' }`,
    args ? `$start.ArgumentList = '${args.replace(/'/g, "''")}'` : "",
    "try { Start-Process @start } catch { if ($_.Exception.NativeErrorCode -eq 1223 -or $_.Exception.InnerException.NativeErrorCode -eq 1223) { exit 1223 }; throw }",
  ]
    .filter(Boolean)
    .join("; ");
  try {
    execFileSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", script], {
      stdio: "ignore",
      windowsHide: true,
    });
  } catch (error) {
    if (!app.requestSingleInstanceLock()) app.exit(0);
    if (error.status !== 1223) {
      elevationError = `Windows не смогла выполнить запуск от имени администратора (${error.code || error.status}). Проверьте доступ к PowerShell и службе UAC.`;
    } else {
      elevationError = "Запрос прав отменён. Приложение осталось в ограниченном режиме.";
    }
    console.error(`повышение прав не выполнено: ${error.message}`);
    return false;
  }
  // Новая копия ждёт освобождения порта. При отмене UAC ядро остаётся живым.
  app.isQuitting = true;
  if (sidecar) sidecar.kill();
  return true;
}

let sidecar = null;
let sessionToken;

function fetchCore(url, init = {}) {
  if (!sessionToken || new URL(url).origin !== BASE) return fetch(url, init);
  return fetch(url, { ...init, redirect: "error", headers: { ...init.headers, "x-prime-session": sessionToken } });
}

async function coreRequest(route, body) {
  const response = await fetchCore(`${BASE}${route}`, {
    signal: AbortSignal.timeout(body ? 35000 : 4000), redirect: "error",
    ...(body && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function startSidecar(binary) {
  if (app.isPackaged || !process.env.VITE_URL) sessionToken = require("node:crypto").randomBytes(32).toString("hex");
  sidecar = spawn(binary, [], {
    cwd: repoRoot,
    env: { ...process.env, PRIMECORE_PORT: String(PORT), PRIMECORE_SESSION: sessionToken || "" },
    stdio: ["ignore", "inherit", "inherit"],
    // Ядро — консольная программа: без этого Windows открывает ей отдельное
    // чёрное окно рядом с интерфейсом.
    windowsHide: true,
  });
  sidecar.once("exit", (code, signal) => {
    if (appSessionStarted && !app.isQuitting) {
      dialog.showErrorBox("Потеряна связь с ядром", `primecore-server завершился (код ${code ?? signal}). Выйдите из PrimeBypass через трей и запустите приложение снова.`);
    }
  });
  sidecar.on("error", (error) => console.error(`primecore-server не запущен: ${error.message}`));
}

// Уже поднятое ядро на нашем порту: `true`/`false` — отвечает и сообщает про
// права, `null` — нет ответа. Несовместимый сервис на порту — ошибка.
//
// Проверка нужна перед запуском своего ядра. Второй процесс порт не займёт и
// молча завершится, а интерфейс станет работать со старым ядром — если у
// того нет прав, запуск обхода упадёт с 740 и без объяснения.
async function runningCoreIsElevated() {
  if (!(await checkHealth(BASE))) return null;
  const response = await fetchCore(`${BASE}/api/ws/privilege`, { signal: AbortSignal.timeout(1500), redirect: "error" });
  if (response.status === 401) return "protected";
  const data = await response.json();
  if (!response.ok && data?.error) throw new Error(data.error);
  if (typeof data?.granted !== "boolean") throw new Error(`Не удалось проверить права ядра на порту ${PORT}. Обновите или закройте запущенное ядро.`);
  return data.granted;
}

async function waitCoreRelease() {
  let state;
  for (let attempt = 0; attempt < 40; attempt += 1) {
    state = await runningCoreIsElevated();
    if (state !== false && state !== "protected") return state;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  return state;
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

async function openExternalUri(targetUrl) {
  const url = String(targetUrl || "").trim();
  if (!url.startsWith("tg://")) return shell.openExternal(url);
  if (!app.getApplicationNameForProtocol("tg://proxy")) {
    throw new Error("Установите Telegram Desktop или назначьте его для ссылок tg:// в настройках Windows.");
  }
  try {
    await shell.openExternal(url);
  } catch {
    throw new Error("Не удалось передать ссылку Telegram Desktop. Проверьте обработчик tg:// в настройках Windows.");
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
  if (isElevated()) {
    if (await runningCoreIsElevated() === true) return { ok: true, already: true };
    return { ok: false, error: "Ядро не запущено с правами администратора. Закройте его и перезапустите PrimeBypass." };
  }
  if (!relaunchElevated(options.autostart === false ? [] : [RESUME_BYPASS])) {
    return { ok: false, error: elevationError };
  }
  app.isQuitting = true;
  setTimeout(() => app.exit(0), 150);
  return { ok: true };
});

// ─────────────────────────── Настройки и автозапуск ──────────────────────────
const SETTINGS_FILE = path.join(app.getPath("userData"), "settings.json");
const SNAPSHOT_FILE = path.join(app.getPath("userData"), "last-bypass.json");

ipcMain.handle("settings:remember-bypass", async (_event, pid) => {
  const status = await coreRequest("/api/ws/status");
  if (pid === null && !status.running) {
    writeSettings(SNAPSHOT_FILE, null);
    return;
  }
  writeSettings(SNAPSHOT_FILE, launchSnapshot(status, pid));
});

function lastBypass() {
  return fs.existsSync(SNAPSHOT_FILE) ? JSON.parse(fs.readFileSync(SNAPSHOT_FILE, "utf8")) : null;
}

const TASK_NAME = "PrimeBypass";
const SCHTASKS = path.join(SYSTEM32, "schtasks.exe");

function loadSettings() {
  try {
    if (fs.existsSync(SETTINGS_FILE)) {
      const data = JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8"));
      return {
        autostart: Boolean(data.autostart),
        startMinimized: data.startMinimized !== false,
        autoBypass: Boolean(data.autoBypass),
        autoTelegram: Boolean(data.autoTelegram),
        autoWarp: Boolean(data.autoWarp),
        excludeGames: Boolean(data.excludeGames),
        checkIntervalMinutes: Number(data.checkIntervalMinutes) || 60,
        warpMode: data.warpMode || "proxy",
      };
    }
  } catch (e) {
    if (app.isReady()) dialog.showErrorBox("Не удалось прочитать настройки", `${e.message}\n${SETTINGS_FILE}`);
    else console.error(`ошибка чтения настроек: ${e.message}`);
  }
  return {
    autostart: false,
    startMinimized: true,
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

function syncWindowsAutostart(enabled, startMinimized, elevated) {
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
        "/rl", elevated ? "highest" : "limited",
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
  fetch: fetchCore,
  loadSettings,
  saveSettings,
  onStateChanged: (state) => {
    warpCachedConnected = Boolean(state.connected);
    if (state.mode) warpCachedMode = state.mode;
    if (mainWindow && !mainWindow.isDestroyed()) {
      try {
        mainWindow.webContents.send("warp:status-changed", state);
      } catch (_) {}
      updateTrayMenu();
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
    updateTrayMenu();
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

async function updateTrayMenu() {
  if (!tray || trayUpdating) return;
  trayUpdating = true;
  try {
    const running = async (route) => {
      try {
        const response = await fetchCore(`${BASE}${route}`, { signal: AbortSignal.timeout(2000) });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const data = await response.json();
        return typeof data.running === "boolean" ? data.running : null;
      } catch (error) {
        console.warn(`Не удалось проверить ${route}: ${error.message}`);
        return null;
      }
    };
    const [bypassRunning, tgRunning, warpRunning] = await Promise.all([
      running("/api/ws/status"), running("/api/tg/proxy"), running("/api/warp/tunnel/status"),
    ]);

    const menu = Menu.buildFromTemplate([
      {
        label: "Открыть PrimeBypass",
        click: showMain,
      },
      { type: "separator" },
      {
        label: bypassRunning === null ? "Обход DPI: нет данных" : bypassRunning ? "Обход DPI: включён" : "Обход DPI: выключен",
        enabled: bypassRunning !== null,
        type: "checkbox",
        checked: Boolean(bypassRunning),
        click: async () => {
          try {
            if (bypassRunning) {
              const response = await fetchCore(`${BASE}/api/ws/stop`, { method: "POST" });
              if (!response.ok) throw new Error(`HTTP ${response.status}`);
            } else if (mainWindow) {
              mainWindow.webContents.send("app:start-bypass");
            } else if (!isElevated()) {
              if (!relaunchElevated([RESUME_BYPASS])) throw new Error(elevationError);
              app.exit(0);
            } else {
              await resumeBypass(coreRequest, lastBypass());
            }
          } catch (e) {
            dialog.showErrorBox("Не удалось переключить обход", e.message);
          }
          setTimeout(() => updateTrayMenu(), 600);
        },
      },
      {
        label: tgRunning === null ? "Прокси Telegram: нет данных" : tgRunning ? "Прокси Telegram: включён" : "Прокси Telegram: выключен",
        enabled: tgRunning !== null,
        type: "checkbox",
        checked: Boolean(tgRunning),
        click: async () => {
          try {
            if (tgRunning) {
              const response = await fetchCore(`${BASE}/api/tg/proxy/stop`, { method: "POST" });
              if (!response.ok) throw new Error(`HTTP ${response.status}`);
            } else {
              await ensureTelegramProxy(coreRequest);
            }
          } catch (e) {
            dialog.showErrorBox("Не удалось переключить прокси Telegram", e.message);
          }
          setTimeout(() => updateTrayMenu(), 600);
        },
      },
      {
        label: "  ↳ Открыть в Telegram",
        click: async () => {
          try {
            const { link } = await ensureTelegramProxy(coreRequest);
            if (!link?.startsWith("tg://proxy?")) throw new Error("Нет ссылки MTProto");
            await openExternalUri(link);
          } catch (error) {
            dialog.showErrorBox("Не удалось открыть Telegram", error.message);
          }
        },
      },
      {
        label: warpRunning === null ? "Cloudflare WARP: нет данных" : warpRunning ? "Cloudflare WARP: включён" : "Cloudflare WARP: выключен",
        enabled: warpRunning !== null && Boolean(mainWindow),
        type: "checkbox",
        checked: Boolean(warpRunning),
        click: () => mainWindow?.webContents.send("app:toggle-warp"),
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

ipcMain.on("app:refresh-tray", () => {
  if (mainWindow && !mainWindow.isDestroyed()) void updateTrayMenu();
});

ipcMain.on("app:show-failure", () => {
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.show();
});

function createTray() {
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
    updateTrayMenu();

    tray.on("click", () => {
      const win = mainWindow;
      if (!win) return showMain();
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

    tray.on("double-click", showMain);

    tray.on("right-click", () => updateTrayMenu());
  } catch (err) {
    console.error(`не удалось инициализировать трей: ${err.message}`);
  }
}

async function createWindow() {
  const settings = loadSettings();
  const isMinimizedArg = process.argv.includes("--minimized") || process.argv.includes("-m");
  const shouldStartMinimized = !windowRequested && !restrictedStartup && (isMinimizedArg || (process.argv.includes(AUTOSTART_FLAG) && settings.startMinimized));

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
      additionalArguments: [`--primecore-api-base=${BASE}`, ...(restrictedStartup ? ["--pb-restricted"] : []), ...(backgroundStarted ? ["--pb-background-started"] : [])],
    },
  });

  mainWindow = window;
  if (sessionToken) {
    window.webContents.session.webRequest.onBeforeSendHeaders({ urls: ["http://127.0.0.1/*"] }, (details, callback) => {
      if (details.webContentsId === window.webContents.id && new URL(details.url).origin === BASE &&
          isTrustedRendererUrl(window.webContents.getURL())) {
        details.requestHeaders["x-prime-session"] = sessionToken;
      }
      callback({ requestHeaders: details.requestHeaders });
    });
  }
  createTray();
  void updateTrayMenu();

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

  window.webContents.on("render-process-gone", (_event, details) => {
    if (details.reason !== "clean-exit") startupFailed(new Error(`Интерфейс завершил работу: ${details.reason}.`));
  });
  await window.loadURL(devUrl?.href ?? "primeproxy://app/index.html");
}

let restrictedStartup = false;
let elevationError = "";
function startupFailed(error) {
  if (app.isQuitting) return;
  app.isQuitting = true;
  dialog.showErrorBox(setupMode ? "Ошибка установщика PrimeBypass" : "Ошибка запуска PrimeBypass", error.message);
  if (!appSessionStarted && sidecar?.pid) sidecar.kill();
  app.quit();
}

app.whenReady().then(async () => {
  if (setupMode) {
    await openInstallerWindow(setupMode, trustedDevUrl(process.env.VITE_URL));
    return;
  }
  if (!app.hasSingleInstanceLock()) return;
  if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) throw new Error("PRIMECORE_PORT должен быть числом от 1 до 65535.");
  const settings = loadSettings();
  const background = process.argv.includes(AUTOSTART_FLAG) && settings.autostart && settings.startMinimized && !settings.autoWarp && !autostartPending;
  const elevated = isElevated();
  if (app.isPackaged && !elevated && background && !settings.autoBypass) {
    restrictedStartup = true;
  } else if (app.isPackaged && !elevated) {
    if (!process.argv.includes("--pb-elevated") && relaunchElevated()) {
      app.exit(0);
      return;
    }
    restrictedStartup = true;
    if (elevationError && !elevationError.includes("отменён")) dialog.showErrorBox("Ограниченный режим", elevationError);
    autostartPending = false;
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

  const coreElevated = elevated && process.platform === "win32" ? await waitCoreRelease() : await runningCoreIsElevated();
  if (coreElevated === false && elevated && process.platform === "win32") {
    // Повышенному приложению досталось ядро без прав — движок обхода в нём
    // не запустится. Говорим об этом прямо, вместо непонятной ошибки 740.
    dialog.showErrorBox(
      "Ядро уже запущено без прав администратора",
      `Порт ${PORT} занят другим ядром PrimeBypass. Закройте все окна PrimeBypass, `
        + "завершите оставшийся процесс primecore-server в диспетчере задач и "
        + "запустите приложение снова — тогда ядро поднимется с нужными правами.",
    );
    app.quit();
    return;
  }

  const binary = sidecarPath();
  if (coreElevated === "protected" || ((app.isPackaged || background) && coreElevated !== null)) {
    throw new Error(`Порт ${PORT} занят другим ядром. Закройте его и запустите PrimeBypass снова.`);
  }
  if (coreElevated === null) startSidecar(binary);
  await waitForCore(BASE, sidecar, binary);
  if (sessionToken) await coreRequest("/api/ws/status");
  if (app.isQuitting) {
    if (sidecar?.pid) sidecar.kill();
    return;
  }
  if (background && (!restrictedStartup || !settings.autoBypass)) {
    backgroundStarted = true;
    try {
      if (settings.autoTelegram) await ensureTelegramProxy(coreRequest, true);
    } catch (error) {
      dialog.showErrorBox("Автозапуск Telegram", error.message);
      windowRequested = true;
    }
    try {
      if (settings.autoBypass) await resumeBypass(coreRequest, lastBypass());
    } catch (error) {
      dialog.showErrorBox("Автозапуск обхода", error.message);
      windowRequested = true;
    }
    createTray();
  }
  appSessionStarted = true;
  if (!backgroundStarted || windowRequested || !tray) await createWindow();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow().catch(startupFailed);
  });
}).catch(startupFailed);

async function stopEngine() {
  await Promise.all(
    ["/api/ws/stop", "/api/tg/proxy/stop", "/api/warp/tunnel/stop"].map(async (route) => {
      try {
        const response = await fetchCore(`${BASE}${route}`, {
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
  if (quitting || !appSessionStarted || !sidecar || sidecar.exitCode !== null) return;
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
