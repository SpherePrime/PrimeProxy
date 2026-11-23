const crypto = require("crypto");
const path = require("path");

let fs;
try {
  fs = require("original-fs");
} catch (_) {
  fs = require("fs");
}

const LOCK_ERROR_CODES = new Set(["EBUSY", "EPERM", "EACCES", "UNKNOWN", "ENOTEMPTY"]);

function isLockErrorCode(code) {
  return typeof code === "string" && LOCK_ERROR_CODES.has(code);
}

function sha256File(filePath, fsImpl = fs) {
  const hash = crypto.createHash("sha256");
  if (typeof fsImpl.openSync === "function" && typeof fsImpl.readSync === "function") {
    const fd = fsImpl.openSync(filePath, "r");
    try {
      const buffer = Buffer.allocUnsafe(65536);
      let bytesRead = 0;
      while ((bytesRead = fsImpl.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
        hash.update(buffer.subarray(0, bytesRead));
      }
      return hash.digest("hex");
    } finally {
      fsImpl.closeSync(fd);
    }
  }
  hash.update(fsImpl.readFileSync(filePath));
  return hash.digest("hex");
}

function filesIdentical(src, dst, fsImpl = fs) {
  try {
    if (!fsImpl.existsSync(src) || !fsImpl.existsSync(dst)) return false;
    const srcStat = fsImpl.statSync(src);
    const dstStat = fsImpl.statSync(dst);
    if (!srcStat.isFile() || !dstStat.isFile()) return false;
    if (srcStat.size !== dstStat.size) return false;
    return sha256File(src, fsImpl) === sha256File(dst, fsImpl);
  } catch (_) {
    return false;
  }
}

function listFiles(root, fsImpl = fs) {
  const result = [];
  const walk = (dir) => {
    for (const entry of fsImpl.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else result.push(full);
    }
  };
  walk(root);
  return result;
}

function folderSizeKb(root, fsImpl = fs) {
  return Math.round(listFiles(root, fsImpl).reduce((total, file) => total + fsImpl.statSync(file).size, 0) / 1024);
}

async function copyTree(source, target, onProgress, options = {}) {
  const activeFs = options.fs || fs;
  const maxAttempts = Number.isInteger(options.maxAttempts) && options.maxAttempts > 0 ? options.maxAttempts : 6;
  const baseDelayMs = typeof options.retryDelayMs === "number" && options.retryDelayMs >= 0 ? options.retryDelayMs : 300;
  const files = listFiles(source, activeFs);
  activeFs.mkdirSync(target, { recursive: true });

  let copied = 0;
  let onLockedCalled = false;

  for (const file of files) {
    const relative = path.relative(source, file);
    const destination = path.join(target, relative);
    activeFs.mkdirSync(path.dirname(destination), { recursive: true });

    let lastErr = null;
    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
      try {
        await activeFs.promises.copyFile(file, destination);
        lastErr = null;
        break;
      } catch (error) {
        lastErr = error;
        if (!isLockErrorCode(error && error.code)) {
          throw error;
        }

        // Если файл удерживается системой/Chromium/WinDivert, но совпадает по размеру и SHA-256 — он уже актуален.
        if (filesIdentical(file, destination, activeFs)) {
          lastErr = null;
          break;
        }

        if (!onLockedCalled && typeof options.onLocked === "function") {
          onLockedCalled = true;
          try {
            await options.onLocked(relative, error);
          } catch (_) {
            // Ошибку очистки не пробрасываем сразу — повторяем копирование и при провале покажем понятное сообщение.
          }
        }

        if (attempt + 1 < maxAttempts) {
          const delay = baseDelayMs * (attempt + 1);
          if (delay > 0) {
            await new Promise((resolve) => setTimeout(resolve, delay));
          }
        }
      }
    }

    if (lastErr) {
      throw new Error(
        `Файл "${relative}" занят запущенным PrimeBypass. Закройте приложение через значок в трее и повторите установку.`,
      );
    }

    copied += 1;
    if (typeof onProgress === "function") {
      onProgress(copied, files.length, relative);
    }
  }

  return files.length;
}

function removePath(target, fsImpl = fs) {
  fsImpl.rmSync(target, { recursive: true, force: true });
}

module.exports = {
  listFiles,
  folderSizeKb,
  copyTree,
  removePath,
  isLockErrorCode,
  filesIdentical,
};
