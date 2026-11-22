const fs = require("original-fs");
const path = require("path");

function listFiles(root) {
  const result = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else result.push(full);
    }
  };
  walk(root);
  return result;
}

function folderSizeKb(root) {
  return Math.round(listFiles(root).reduce((total, file) => total + fs.statSync(file).size, 0) / 1024);
}

async function copyTree(source, target, onProgress) {
  const files = listFiles(source);
  fs.mkdirSync(target, { recursive: true });
  let copied = 0;
  for (const file of files) {
    const relative = path.relative(source, file);
    const destination = path.join(target, relative);
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    
    let lastErr = null;
    for (let attempt = 0; attempt < 6; attempt++) {
      try {
        await fs.promises.copyFile(file, destination);
        lastErr = null;
        break;
      } catch (error) {
        lastErr = error;
        if (error.code === "EBUSY" || error.code === "EPERM") {
          // Если файл уже существует в назначении и совпадает по размеру (например,
          // системный драйвер WinDivert, удерживаемый ядром Windows), считаем его успешно скопированным.
          try {
            if (fs.existsSync(destination)) {
              const srcStat = fs.statSync(file);
              const dstStat = fs.statSync(destination);
              if (srcStat.size === dstStat.size && srcStat.size > 0) {
                lastErr = null;
                break;
              }
            }
          } catch (_) {}

          // Если файл действительно заблокирован сторонним процессом, гасим остаточные сторонние процессы
          try {
            const myPid = process.pid;
            const ps = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
            const script = [
              "Stop-Service -Name 'WinDivert', 'WinDivert14' -Force -ErrorAction SilentlyContinue",
              "Get-Process -Name 'primecore-server', 'winws2', 'killall' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
              "Get-CimInstance Win32_Process -Filter \"Name = 'PrimeBypass.exe'\" -ErrorAction SilentlyContinue | Where-Object {",
              "  $p = $_.ExecutablePath",
              "  if (-not $p) { return $false }",
              "  if ($p -like '*PrimeBypassSetup*') { return $false }",
              `  if ($_.ProcessId -eq ${myPid}) { return $false }`,
              "  return $true",
              "} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }",
            ].join("; ");
            require("child_process").execFileSync(ps, ["-NoProfile", "-NonInteractive", "-Command", script], {
              stdio: "ignore",
              windowsHide: true,
            });
          } catch (_) {}
          await new Promise((resolve) => setTimeout(resolve, 500));
        } else {
          throw error;
        }
      }
    }
    if (lastErr) {
      throw new Error(`Файл "${relative}" заблокирован. Закройте запущенный PrimeBypass и повторите установку.`);
    }
    copied += 1;
    onProgress(copied, files.length, relative);
  }
  return files.length;
}

function removePath(target) {
  fs.rmSync(target, { recursive: true, force: true });
}

module.exports = { listFiles, folderSizeKb, copyTree, removePath };
