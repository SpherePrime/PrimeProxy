const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const {
  isLockErrorCode,
  filesIdentical,
  copyTree,
} = require("./installer-files.cjs");

function makeTempDir(prefix = "pb-installer-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("isLockErrorCode recognizes Windows lock error codes", () => {
  for (const code of ["UNKNOWN", "EBUSY", "EPERM", "EACCES", "ENOTEMPTY"]) {
    assert.equal(isLockErrorCode(code), true, `expected ${code} to be a lock error`);
  }
  for (const code of ["ENOENT", "EISDIR", "EEXIST", "", null, undefined, 123]) {
    assert.equal(isLockErrorCode(code), false, `expected ${String(code)} not to be a lock error`);
  }
});

test("filesIdentical checks both size and SHA-256 content", () => {
  const dir = makeTempDir();
  try {
    const a = path.join(dir, "a.bin");
    const b = path.join(dir, "b.bin");
    const c = path.join(dir, "c.bin");
    const d = path.join(dir, "d.bin");
    const missing = path.join(dir, "missing.bin");

    fs.writeFileSync(a, Buffer.from("icudtl-content-1234"));
    fs.writeFileSync(b, Buffer.from("icudtl-content-1234"));
    fs.writeFileSync(c, Buffer.from("icudtl-content-9999")); // same byte length, different SHA-256
    fs.writeFileSync(d, Buffer.from("short"));

    assert.equal(filesIdentical(a, b), true);
    assert.equal(filesIdentical(a, c), false);
    assert.equal(filesIdentical(a, d), false);
    assert.equal(filesIdentical(a, missing), false);
    assert.equal(filesIdentical(missing, b), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("copyTree copies nested files and overwrites outdated files", async () => {
  const root = makeTempDir();
  try {
    const src = path.join(root, "src");
    const dst = path.join(root, "dst");
    fs.mkdirSync(path.join(src, "resources"), { recursive: true });
    fs.mkdirSync(dst, { recursive: true });

    fs.writeFileSync(path.join(src, "icudtl.dat"), "new-icu-data");
    fs.writeFileSync(path.join(src, "resources", "app.txt"), "hello");
    fs.writeFileSync(path.join(dst, "icudtl.dat"), "old-icu-data");

    const progressEvents = [];
    const total = await copyTree(src, dst, (copied, count, relative) => {
      progressEvents.push({ copied, count, relative });
    });

    assert.equal(total, 2);
    assert.equal(progressEvents.length, 2);
    assert.equal(fs.readFileSync(path.join(dst, "icudtl.dat"), "utf8"), "new-icu-data");
    assert.equal(fs.readFileSync(path.join(dst, "resources", "app.txt"), "utf8"), "hello");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("copyTree retries on UNKNOWN lock error, invokes onLocked once, and succeeds", async () => {
  const root = makeTempDir();
  try {
    const src = path.join(root, "src");
    const dst = path.join(root, "dst");
    fs.mkdirSync(src, { recursive: true });
    fs.mkdirSync(dst, { recursive: true });

    fs.writeFileSync(path.join(src, "icudtl.dat"), "new-icu-payload");
    fs.writeFileSync(path.join(src, "other.dll"), "new-dll-payload");
    fs.writeFileSync(path.join(dst, "icudtl.dat"), "old-icu-payload");
    fs.writeFileSync(path.join(dst, "other.dll"), "old-dll-payload");

    let icuFailures = 0;
    let otherFailures = 0;
    let onLockedCalls = 0;

    const mockFs = {
      ...fs,
      promises: {
        ...fs.promises,
        async copyFile(from, to) {
          if (path.basename(to) === "icudtl.dat" && icuFailures < 2) {
            icuFailures += 1;
            const err = new Error(`UNKNOWN: unknown error, copyfile '${from}' -> '${to}'`);
            err.code = "UNKNOWN";
            throw err;
          }
          if (path.basename(to) === "other.dll" && otherFailures < 1) {
            otherFailures += 1;
            const err = new Error("EBUSY: resource busy or locked");
            err.code = "EBUSY";
            throw err;
          }
          return fs.promises.copyFile(from, to);
        },
      },
    };

    const copied = await copyTree(src, dst, null, {
      fs: mockFs,
      retryDelayMs: 1,
      onLocked: async () => {
        onLockedCalls += 1;
      },
    });

    assert.equal(copied, 2);
    assert.equal(onLockedCalls, 1);
    assert.equal(icuFailures, 2);
    assert.equal(otherFailures, 1);
    assert.equal(fs.readFileSync(path.join(dst, "icudtl.dat"), "utf8"), "new-icu-payload");
    assert.equal(fs.readFileSync(path.join(dst, "other.dll"), "utf8"), "new-dll-payload");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("copyTree treats locked file with identical SHA-256 as up to date without calling onLocked", async () => {
  const root = makeTempDir();
  try {
    const src = path.join(root, "src");
    const dst = path.join(root, "dst");
    fs.mkdirSync(src, { recursive: true });
    fs.mkdirSync(dst, { recursive: true });

    fs.writeFileSync(path.join(src, "icudtl.dat"), "identical-icu-bytes");
    fs.writeFileSync(path.join(dst, "icudtl.dat"), "identical-icu-bytes");

    let onLockedCalls = 0;
    const mockFs = {
      ...fs,
      promises: {
        ...fs.promises,
        async copyFile(from, to) {
          const err = new Error(`UNKNOWN: unknown error, copyfile '${from}' -> '${to}'`);
          err.code = "UNKNOWN";
          throw err;
        },
      },
    };

    const copied = await copyTree(src, dst, null, {
      fs: mockFs,
      retryDelayMs: 1,
      onLocked: async () => {
        onLockedCalls += 1;
      },
    });

    assert.equal(copied, 1);
    assert.equal(onLockedCalls, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("copyTree throws clear Russian error after retries are exhausted", async () => {
  const root = makeTempDir();
  try {
    const src = path.join(root, "src");
    const dst = path.join(root, "dst");
    fs.mkdirSync(src, { recursive: true });
    fs.mkdirSync(dst, { recursive: true });

    fs.writeFileSync(path.join(src, "icudtl.dat"), "new-icu");
    fs.writeFileSync(path.join(dst, "icudtl.dat"), "old-icu");

    let onLockedCalls = 0;
    let attempts = 0;
    const mockFs = {
      ...fs,
      promises: {
        ...fs.promises,
        async copyFile(from, to) {
          attempts += 1;
          const err = new Error(`UNKNOWN: unknown error, copyfile '${from}' -> '${to}'`);
          err.code = "UNKNOWN";
          throw err;
        },
      },
    };

    await assert.rejects(
      () =>
        copyTree(src, dst, null, {
          fs: mockFs,
          maxAttempts: 3,
          retryDelayMs: 1,
          onLocked: async () => {
            onLockedCalls += 1;
          },
        }),
      (err) => {
        assert.match(err.message, /icudtl\.dat/);
        assert.match(err.message, /занят запущенным PrimeBypass/);
        assert.match(err.message, /Закройте приложение через значок в трее/);
        return true;
      },
    );

    assert.equal(attempts, 3);
    assert.equal(onLockedCalls, 1);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("copyTree immediately rethrows non-lock errors without invoking onLocked", async () => {
  const root = makeTempDir();
  try {
    const src = path.join(root, "src");
    const dst = path.join(root, "dst");
    fs.mkdirSync(src, { recursive: true });
    fs.mkdirSync(dst, { recursive: true });
    fs.writeFileSync(path.join(src, "file.bin"), "data");

    let onLockedCalls = 0;
    let attempts = 0;
    const mockFs = {
      ...fs,
      promises: {
        ...fs.promises,
        async copyFile() {
          attempts += 1;
          const err = new Error("ENOENT: no such file or directory");
          err.code = "ENOENT";
          throw err;
        },
      },
    };

    await assert.rejects(
      () =>
        copyTree(src, dst, null, {
          fs: mockFs,
          maxAttempts: 4,
          retryDelayMs: 1,
          onLocked: async () => {
            onLockedCalls += 1;
          },
        }),
      (err) => err.code === "ENOENT",
    );

    assert.equal(attempts, 1);
    assert.equal(onLockedCalls, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
