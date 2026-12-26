const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createServer } = require("node:http");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { tokenIsElevated, elevationArgs, checkHealth, waitForCore } = require("../electron/startup.cjs");

test("Windows integrity level distinguishes a filtered token, elevated processes and probe failure", () => {
  assert.equal(tokenIsElevated('"Administrators","S-1-5-32-544"\n"S-1-16-8192"'), false);
  assert.equal(tokenIsElevated('"S-1-16-8448"'), false);
  assert.equal(tokenIsElevated('"S-1-16-12288"'), true);
  assert.equal(tokenIsElevated('"S-1-16-16384"'), true);
  assert.throws(() => tokenIsElevated(""), /уровень/);
});

test("packaged UAC preserves tray startup but never forwards arbitrary flags", () => {
  const argv = ["PrimeBypass.exe", "--minimized", "--pb-autostart", "--pb-installer", "--uninstall", "--pb-resume-bypass"];
  assert.deepEqual(elevationArgs(argv, true), ["--pb-run", "--pb-autostart", "--minimized", "--pb-elevated"]);
  assert.deepEqual(elevationArgs(argv.slice(0, 1), true, ["--pb-resume-bypass"]), ["--pb-run", "--pb-elevated", "--pb-resume-bypass"]);
});

test("development UAC keeps the app path", () => {
  assert.deepEqual(elevationArgs(["electron.exe", "C:\\Prime Test"], false), ["C:\\Prime Test", "--pb-elevated"]);
});

test("health checks reject other services including a successful HTTP response", async (t) => {
  let body = "Not PrimeCore";
  const server = createServer((_req, res) => res.end(body));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  await assert.rejects(checkHealth(base), new RegExp(String(server.address().port)));
  body = JSON.stringify({ service: "other", status: "ok" });
  await assert.rejects(checkHealth(base), /занят/);
  body = JSON.stringify({ service: "primecore-server", status: "ok" });
  await waitForCore(base, null);
});

test("missing executable and early exit fail before the startup timeout", { timeout: 5000 }, async () => {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  await new Promise((resolve) => server.close(resolve));
  assert.equal(await checkHealth(base), false);
  const missing = `${process.execPath}.does-not-exist`;
  await assert.rejects(waitForCore(base, spawn(missing), missing), /Файл не найден/);
  await assert.rejects(waitForCore(base, spawn(process.execPath, ["-e", "process.exit(17)"]), process.execPath), /код 17/);
});
