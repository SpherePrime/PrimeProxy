const { app, BrowserWindow, dialog, ipcMain, shell } = require("electron");
const { execFile, execFileSync, spawn } = require("child_process");
const path = require("path");
let fs;
try {
  fs = require("original-fs");
} catch (_) {
  fs = require("fs");
}
const { copyTree, folderSizeKb, removePath } = require("./installer-files.cjs");

const APP_NAME = "PrimeBypass";
const EXE_NAME = `${APP_NAME}.exe`;
const UNINSTALL_KEY = `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${APP_NAME}`;
const SYSTEM32 = path.join(process.env.SystemRoot || "C:\\Windows", "System32");
const POWERSHELL = path.join(SYSTEM32, "WindowsPowerShell", "v1.0", "powershell.exe");
const REG = path.join(SYSTEM32, "reg.exe");

function installerMode() {
  if (process.argv.includes("--uninstall")) return "uninstall";
  if (process.argv.includes("--pb-installer")) return "install";
  if (process.env.PORTABLE_EXECUTABLE_FILE && !process.argv.includes("--pb-run")) return "install";
  return null;
}

function defaultInstallDir() {
  const base = process.env.LOCALAPPDATA || path.join(app.getPath("home"), "AppData", "Local");
  return path.join(base, "Programs", APP_NAME);
}

function sourceDir() {
  if (process.env.PB_INSTALLER_SOURCE) return process.env.PB_INSTALLER_SOURCE;
  return path.dirname(process.execPath);
}

function run(file, args, env = {}) {
  return new Promise((resolve, reject) => {
    execFile(file, args, { windowsHide: true, env: { ...process.env, ...env } }, (error, stdout, stderr) => {
      if (error) reject(new Error((stderr || error.message).toString().trim()));
      else resolve(stdout.toString());
    });
  });
}

async function createShortcut(linkPath, target, workingDir) {
  const icoCandidate = path.join(workingDir, "resources", "resources", "system", "ico", "PrimeBypass.ico");
  const iconFile = fs.existsSync(icoCandidate) ? icoCandidate : target;

  if (fs.existsSync(linkPath)) {
    try {
      removePath(linkPath);
    } catch (_) {}
  }

  const script = [
    "$shell = New-Object -ComObject WScript.Shell",
    "$link = $shell.CreateShortcut($env:PB_LINK)",
    "$link.TargetPath = $env:PB_TARGET",
    "$link.WorkingDirectory = $env:PB_WORKDIR",
    "$link.IconLocation = \"$env:PB_ICON,0\"",
    "$link.Description = 'PrimeBypass'",
    "$link.Save()",
    "try {",
    "  $bytes = [System.IO.File]::ReadAllBytes($env:PB_LINK)",
    "  $bytes[0x15] = $bytes[0x15] -bor 0x20", // Флаг запуска от Администратора
    "  [System.IO.File]::WriteAllBytes($env:PB_LINK, $bytes)",
    "} catch {}",
    "try {",
    "  $sh = Add-Type -MemberDefinition '[DllImport(\"shell32.dll\")] public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);' -Name 'ShellIconCache' -Namespace 'Win32' -PassThru",
    "  $sh::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)", // SHCNE_ASSOCCHANGED: сброс кэша иконок Windows
    "} catch {}",
  ].join("; ");

  await run(POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", script], {
    PB_LINK: linkPath,
    PB_TARGET: target,
    PB_WORKDIR: workingDir,
    PB_ICON: iconFile,
  });
}

function shortcutPaths() {
  const startMenu = path.join(app.getPath("appData"), "Microsoft", "Windows", "Start Menu", "Programs");
  return {
    desktop: path.join(app.getPath("desktop"), `${APP_NAME}.lnk`),
    startMenu: path.join(startMenu, `${APP_NAME}.lnk`),
  };
}

async function writeUninstallEntry(installDir) {
  const exe = path.join(installDir, EXE_NAME);
  const values = [
    ["DisplayName", "REG_SZ", APP_NAME],
    ["DisplayVersion", "REG_SZ", app.getVersion()],
    ["Publisher", "REG_SZ", "SpherePrime"],
    ["DisplayIcon", "REG_SZ", `${exe},0`],
    ["InstallLocation", "REG_SZ", installDir],
    ["UninstallString", "REG_SZ", `"${exe}" --uninstall`],
    ["NoModify", "REG_DWORD", "1"],
    ["NoRepair", "REG_DWORD", "1"],
    ["EstimatedSize", "REG_DWORD", String(folderSizeKb(installDir))],
  ];
  for (const [name, type, data] of values) {
    await run(REG, ["add", UNINSTALL_KEY, "/v", name, "/t", type, "/d", data, "/f"]);
  }
}

async function readInstallLocation() {
  try {
    const output = await run(REG, ["query", UNINSTALL_KEY, "/v", "InstallLocation"]);
    const match = output.match(/InstallLocation\s+REG_SZ\s+(.+)/);
    return match ? match[1].trim() : null;
  } catch {
    return null;
  }
}

async function isAppInstalled() {
  const regLoc = await readInstallLocation();
  if (regLoc && fs.existsSync(regLoc)) return regLoc;
  const def = defaultInstallDir();
  if (fs.existsSync(path.join(def, EXE_NAME))) return def;
  return null;
}

function psQuote(value) {
  return `'${String(value || "").replace(/'/g, "''")}'`;
}

function getOwnProcessIds() {
  const pids = new Set([process.pid]);
  try {
    if (typeof app.getAppMetrics === "function") {
      for (const metric of app.getAppMetrics()) {
        if (metric && Number.isInteger(metric.pid) && metric.pid > 0) {
          pids.add(metric.pid);
        }
      }
    }
  } catch (_) {}
  return Array.from(pids);
}

function buildStopScript({ ownPids, source, waitForExit = true }) {
  const ownList = ownPids.length > 0 ? ownPids.join(", ") : String(process.pid);
  const srcLiteral = psQuote(source);
  const lines = [
    `$own = @(${ownList})`,
    `$source = ${srcLiteral}`,
    "Stop-Service -Name 'WinDivert', 'WinDivert14' -Force -ErrorAction SilentlyContinue",
    "Get-Process -Name 'primecore-server', 'winws2', 'killall' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
    "$procs = Get-Process -Name 'PrimeBypass' -ErrorAction SilentlyContinue | Where-Object {",
    "  if ($own -contains $_.Id) { return $false }",
    "  $p = ''",
    "  try { $p = $_.Path } catch {}",
    "  if ($p -and ($p -like '*PrimeBypassSetup*' -or ($source -and $p.StartsWith($source, [System.StringComparison]::OrdinalIgnoreCase)))) { return $false }",
    "  return $true",
    "}",
    "if ($procs) {",
    "  $procs | ForEach-Object {",
    "    try { $_.CloseMainWindow() | Out-Null } catch {}",
    "    try { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } catch {}",
    "    try { Start-Process 'taskkill.exe' -ArgumentList '/F', '/T', '/PID', $_.Id -NoNewWindow -Wait -ErrorAction SilentlyContinue } catch {}",
    "  }",
    "}",
  ];
  if (waitForExit) {
    lines.push(
      "for ($i = 0; $i -lt 15; $i++) {",
      "  $rem = Get-Process -Name 'PrimeBypass', 'primecore-server', 'winws2' -ErrorAction SilentlyContinue | Where-Object {",
      "    if ($own -contains $_.Id) { return $false }",
      "    $p = ''",
      "    try { $p = $_.Path } catch {}",
      "    if ($_.ProcessName -eq 'PrimeBypass' -and $p -and ($p -like '*PrimeBypassSetup*' -or ($source -and $p.StartsWith($source, [System.StringComparison]::OrdinalIgnoreCase)))) { return $false }",
      "    return $true",
      "  }",
      "  if (-not $rem) { break }",
      "  Start-Sleep -Milliseconds 200",
      "}",
    );
  }
  return lines.join("\n");
}

async function hasRemainingExternalProcesses({ ownPids, source }) {
  const ownList = ownPids.length > 0 ? ownPids.join(", ") : String(process.pid);
  const srcLiteral = psQuote(source);
  const checkScript = [
    `$own = @(${ownList})`,
    `$source = ${srcLiteral}`,
    "$rem = Get-Process -Name 'PrimeBypass', 'primecore-server', 'winws2' -ErrorAction SilentlyContinue | Where-Object {",
    "  if ($own -contains $_.Id) { return $false }",
    "  $p = ''",
    "  try { $p = $_.Path } catch {}",
    "  if ($_.ProcessName -eq 'PrimeBypass' -and $p -and ($p -like '*PrimeBypassSetup*' -or ($source -and $p.StartsWith($source, [System.StringComparison]::OrdinalIgnoreCase)))) { return $false }",
    "  return $true",
    "}",
    "if ($rem) { Write-Output (($rem | Select-Object -ExpandProperty Id) -join ',') }",
  ].join("\n");
  const encoded = Buffer.from(checkScript, "utf16le").toString("base64");
  try {
    const out = await run(POWERSHELL, ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]);
    return out.trim().length > 0;
  } catch (_) {
    return false;
  }
}

async function stopExternalProcessesElevated({ ownPids, source }) {
  const stopScript = buildStopScript({ ownPids, source, waitForExit: true });
  const encoded = Buffer.from(stopScript, "utf16le").toString("base64");
  const launcherScript = [
    "$ErrorActionPreference = 'Stop'",
    `$argList = @('-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', ${psQuote(encoded)})`,
    `Start-Process -FilePath ${psQuote(POWERSHELL)} -ArgumentList $argList -Verb RunAs -WindowStyle Hidden -Wait`,
  ].join("; ");
  const launcherEncoded = Buffer.from(launcherScript, "utf16le").toString("base64");
  await run(POWERSHELL, ["-NoProfile", "-NonInteractive", "-EncodedCommand", launcherEncoded]);
}

async function stopCoreViaHttp() {
  const port = Number(process.env.PRIMECORE_PORT || 7290);
  try {
    await fetch(`http://127.0.0.1:${port}/api/ws/stop`, {
      method: "POST",
      signal: AbortSignal.timeout(1500),
    });
  } catch (_) {
    // Ядро может быть не запущено — игнорируем.
  }
}

async function closeRunningInstances(target, options = {}) {
  if (process.platform !== "win32") return { elevated: false, remaining: false };
  const allowElevate = options.allowElevate !== false;
  const ownPids = getOwnProcessIds();
  const source = sourceDir();

  await stopCoreViaHttp();

  const nonElevatedEncoded = Buffer.from(
    buildStopScript({ ownPids, source, waitForExit: true }),
    "utf16le",
  ).toString("base64");
  try {
    await run(POWERSHELL, ["-NoProfile", "-NonInteractive", "-EncodedCommand", nonElevatedEncoded], {
      PB_SOURCE: source,
      PB_TARGET: target || "",
    });
  } catch (_) {}

  let remaining = await hasRemainingExternalProcesses({ ownPids, source });
  let elevated = false;
  if (remaining && allowElevate) {
    try {
      await stopExternalProcessesElevated({ ownPids, source });
      elevated = true;
      await new Promise((resolve) => setTimeout(resolve, 400));
      remaining = await hasRemainingExternalProcesses({ ownPids, source });
    } catch (_) {
      // Пользователь отклонил UAC или повышение прав недоступно.
    }
  }

  await new Promise((resolve) => setTimeout(resolve, 400));
  return { elevated, remaining };
}

async function install(window, options) {
  const send = (state) => window.webContents.send("installer:progress", state);
  const target = path.resolve(options.dir);
  const source = sourceDir();
  if (path.resolve(source).toLowerCase() === target.toLowerCase()) throw new Error("Приложение уже установлено в эту папку.");

  send({ stage: "prepare", percent: 2, label: "Останавливаю запущенные процессы PrimeBypass…" });
  const closeResult = await closeRunningInstances(target, { allowElevate: true });
  const elevateAlreadyHandled = closeResult.elevated || closeResult.remaining;

  send({ stage: "copy", percent: 5, label: "Копирую файлы…" });
  await copyTree(
    source,
    target,
    (copied, total, relative) => {
      if (copied % 8 === 0 || copied === total) {
        send({ stage: "copy", percent: 5 + Math.round((copied / total) * 83), label: relative });
      }
    },
    {
      onLocked: async () => {
        await closeRunningInstances(target, { allowElevate: !elevateAlreadyHandled });
      },
    },
  );

  send({ stage: "shortcuts", percent: 92, label: "Создаю ярлыки…" });
  const exe = path.join(target, EXE_NAME);
  const links = shortcutPaths();
  fs.mkdirSync(path.dirname(links.startMenu), { recursive: true });
  await createShortcut(links.startMenu, exe, target);
  if (options.desktop) await createShortcut(links.desktop, exe, target);

  send({ stage: "register", percent: 97, label: "Регистрирую в системе…" });
  await writeUninstallEntry(target);

  send({ stage: "done", percent: 100, label: "Готово" });
  return { exe };
}

function launchInstalled(exe) {
  const env = { ...process.env };
  delete env.PORTABLE_EXECUTABLE_FILE;
  delete env.PORTABLE_EXECUTABLE_DIR;
  delete env.PORTABLE_EXECUTABLE_APP_FILENAME;
  delete env.PB_INSTALLER_SOURCE;
  const targetDir = path.dirname(exe);
  const script = [
    "$ErrorActionPreference = 'Stop'",
    `$start = @{ FilePath = '${exe.replace(/'/g, "''")}'; WorkingDirectory = '${targetDir.replace(/'/g, "''")}'; Verb = 'RunAs' }`,
    "Start-Process @start",
  ].join("; ");
  try {
    execFileSync(POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", script], {
      stdio: "ignore",
      windowsHide: true,
    });
  } catch (_) {
    spawn(exe, [], { detached: true, stdio: "ignore", cwd: targetDir, env }).unref();
  }
}

async function uninstall(window, options) {
  const send = (state) => window.webContents.send("installer:progress", state);
  const installDir = (await readInstallLocation()) || path.dirname(process.execPath);
  send({ stage: "prepare", percent: 5, label: "Останавливаю запущенные процессы PrimeBypass…" });
  await closeRunningInstances(installDir);
  send({ stage: "shortcuts", percent: 25, label: "Удаляю ярлыки…" });
  const links = shortcutPaths();
  for (const link of [links.desktop, links.startMenu]) removePath(link);

  send({ stage: "register", percent: 55, label: "Убираю запись из системы…" });
  await run(REG, ["delete", UNINSTALL_KEY, "/f"]).catch(() => undefined);
  const schtasks = path.join(SYSTEM32, "schtasks.exe");
  await run(schtasks, ["/delete", "/tn", APP_NAME, "/f"]).catch(() => undefined);

  if (options.removeData) {
    send({ stage: "data", percent: 75, label: "Удаляю настройки…" });
    const dataDir = path.join(process.env.LOCALAPPDATA || "", "primebypass");
    if (process.env.LOCALAPPDATA) removePath(dataDir);
    removePath(app.getPath("userData"));
  }

  send({ stage: "done", percent: 100, label: "Готово" });
  const cmd = path.join(SYSTEM32, "cmd.exe");
  spawn(cmd, ["/c", `ping 127.0.0.1 -n 3 > nul & rmdir /s /q "${installDir}"`], {
    detached: true,
    stdio: "ignore",
    windowsHide: true,
  }).unref();
  return { dir: installDir };
}

function openInstallerWindow(mode) {
  const appIconPath = path.join(__dirname, "..", "build", "icon.ico");
  const window = new BrowserWindow({
    width: 820,
    height: 520,
    resizable: false,
    maximizable: false,
    frame: false,
    show: false,
    title: mode === "install" ? "Установка PrimeBypass" : "Удаление PrimeBypass",
    icon: fs.existsSync(appIconPath) ? appIconPath : undefined,
    backgroundColor: "#0c0c0c",
    webPreferences: { preload: path.join(__dirname, "installer-preload.cjs") },
  });

  ipcMain.handle("installer:info", async () => {
    const installedDir = await isAppInstalled();
    return {
      mode,
      version: app.getVersion(),
      defaultDir: installedDir || defaultInstallDir(),
      installed: Boolean(installedDir),
    };
  });
  ipcMain.handle("installer:pick-dir", async (_event, current) => {
    const result = await dialog.showOpenDialog(window, {
      title: "Папка установки",
      defaultPath: current,
      properties: ["openDirectory", "createDirectory"],
    });
    if (result.canceled || !result.filePaths[0]) return null;
    const chosen = result.filePaths[0];
    return path.basename(chosen).toLowerCase() === APP_NAME.toLowerCase() ? chosen : path.join(chosen, APP_NAME);
  });
  ipcMain.handle("installer:install", async (_event, options) => {
    try {
      return { ok: true, ...(await install(window, options)) };
    } catch (error) {
      return { ok: false, error: error.message };
    }
  });
  ipcMain.handle("installer:uninstall", async (_event, options) => {
    try {
      return { ok: true, ...(await uninstall(window, options)) };
    } catch (error) {
      return { ok: false, error: error.message };
    }
  });
  ipcMain.on("installer:launch", (_event, exe) => {
    launchInstalled(exe);
    app.quit();
  });
  ipcMain.on("installer:close", () => app.quit());
  ipcMain.on("installer:minimize", () => window.minimize());
  ipcMain.on("installer:open-folder", (_event, dir) => shell.openPath(dir));

  window.once("ready-to-show", () => {
    if (!window.isDestroyed()) window.show();
  });
  setTimeout(() => {
    if (!window.isDestroyed() && !window.isVisible()) window.show();
  }, 1000);

  window.webContents.on("did-fail-load", (_e, code, desc) => {
    console.error("installer did-fail-load:", code, desc);
  });
  window.webContents.on("render-process-gone", (_e, details) => {
    console.error("installer render-process-gone:", details);
  });

  const devUrl = process.env.VITE_URL;
  if (devUrl) window.loadURL(`${devUrl.replace(/\/$/, "")}/installer.html`);
  else window.loadFile(path.join(__dirname, "..", "dist", "installer.html"));
  return window;
}

module.exports = { installerMode, openInstallerWindow };
