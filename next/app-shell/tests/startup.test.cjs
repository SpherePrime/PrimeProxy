const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createServer } = require("node:http");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { tokenIsElevated, elevationArgs, checkHealth, waitForCore, launchSnapshot, resumeBypass, ensureTelegramProxy } = require("../electron/startup.cjs");

test("Background restore reuses only the successful selection, checks ownership and does not start twice", async () => {
  for (const selection of [
    { names: ["general ALT14"], system_wide: true, excluded_domains: ["steamcommunity.com"], game_filter: true },
    { names: ["YouTube"], hostlist_mode: "hostlist", qnum: 300 },
    { names: [], custom_sites: [{ name: "ALT", domains: ["a.test"] }] },
  ]) {
    const status = { running: true, pid: 12, root: true, ...selection };
    assert.throws(() => launchSnapshot(status, 13), /изменилось/);
    const saved = JSON.parse(JSON.stringify(launchSnapshot(status, 12)));
    assert.deepEqual(saved, selection);
    let starts = 0;
    const request = async (path, body) => {
      if (path === "/api/ws/status") return { running: starts > 0, pid: 24 };
      assert.equal(path, "/api/ws/start");
      assert.deepEqual(body, saved);
      starts++;
      return { ok: true, pid: 24 };
    };
    await resumeBypass(request, saved);
    await resumeBypass(request, saved);
    assert.equal(starts, 1);
  }
  await assert.rejects(resumeBypass(assert.fail, null), /сначала включите/);
});

test("Telegram opening a running proxy is read-only and background start preserves the local worker", async () => {
  const config = { host: "127.0.0.1", port: 23111, domain: "worker.test" };
  const active = { ...config, running: true, link: "tg://proxy?server=127.0.0.1&port=23111&secret=test" };
  const calls = [];
  assert.equal(await ensureTelegramProxy(async route => { calls.push(route); return active; }), active);
  assert.deepEqual(calls, ["/api/tg/proxy"]);
  const result = await ensureTelegramProxy(async (route, body) => {
    if (route === "/api/tg/proxy") return config;
    assert.equal(route, "/api/tg/proxy/start");
    assert.deepEqual(body, config);
    return { ...active, ok: true };
  }, true);
  assert.equal(result.link, active.link);
  await assert.rejects(ensureTelegramProxy(async () => ({ ...config, host: "0.0.0.0" }), true), /локальном/);
});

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
