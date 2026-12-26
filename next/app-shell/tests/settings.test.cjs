const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { writeSettings, commitSettings } = require("../electron/settings.cjs");

const initial = { autostart: false, startMinimized: false };

test("Failed file write does not touch Windows tasks", () => {
  const result = commitSettings(initial, { autostart: true }, () => false, assert.fail);
  assert.equal(result.ok, false);
  assert.deepEqual(result.settings, initial);
});

test("Changing startMinimized with autostart off leaves the scheduler alone", () => {
  const result = commitSettings(initial, { startMinimized: true }, () => true, assert.fail);
  assert.equal(result.ok, true);
  assert.equal(result.settings.startMinimized, true);
});

test("Scheduler rejection rolls back the file and leaves no temporary files", (t) => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "prime-settings-"));
  const file = path.join(folder, "settings.json");
  t.after(() => { fs.rmSync(file, { force: true }); fs.rmdirSync(folder); });
  const result = commitSettings(initial, { autostart: true }, (data) => {
    writeSettings(file, data);
    return true;
  }, () => false);
  assert.equal(result.ok, false);
  assert.deepEqual(JSON.parse(fs.readFileSync(file, "utf8")), initial);
  assert.deepEqual(fs.readdirSync(folder), ["settings.json"]);
});

test("Existing task follows minimized setting", () => {
  const calls = [];
  const result = commitSettings({ ...initial, autostart: true }, { startMinimized: true },
    () => true, (...args) => { calls.push(args); return true; });
  assert.equal(result.ok, true);
  assert.deepEqual(calls, [[true, true, false]]);
});

test("Tray-only Telegram uses limited rights and enabling DPI or WARP updates task privileges", () => {
  const calls = [];
  let settings = { autostart: false, startMinimized: true, autoTelegram: true };
  for (const patch of [{ autostart: true }, { autoBypass: true }, { autoBypass: false }, { autoWarp: true }]) {
    const result = commitSettings(settings, patch, () => true, (...args) => { calls.push(args); return true; });
    assert.equal(result.ok, true);
    settings = result.settings;
  }
  assert.deepEqual(calls, [[true, true, false], [true, true, true], [true, true, false], [true, true, true]]);
});
