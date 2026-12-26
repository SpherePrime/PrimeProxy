const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

function load(file, dependencies = {}, globals = {}) {
  const source = fs.readFileSync(path.join(__dirname, "../src", file), "utf8");
  const { outputText } = ts.transpileModule(source.replaceAll("import.meta.env.VITE_API", "undefined"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  });
  const exports = {};
  new Function("exports", "require", ...Object.keys(globals), outputText)(
    exports, id => dependencies[id], ...Object.values(globals),
  );
  return exports;
}

const presets = ["A", "B", "C"].map(name => ({ name, description: "" }));
function ranking() {
  const data = new Map();
  const localStorage = { getItem: key => data.get(key), setItem: (key, value) => data.set(key, value) };
  return load("components/bypass/profileRanking.ts", { "./presetCatalog": { isGameTarget: () => false } }, { localStorage });
}

test("Measured profiles outrank estimates and failed probes never appear as measurements", () => {
  const { getTop5Profiles, applyMeasuredLatency } = ranking();
  const initial = getTop5Profiles("Example", presets, false);
  assert.equal(initial.length, 3);
  assert.ok(initial.every(item => !item.measured && !item.lastTested));
  applyMeasuredLatency("Example", "C", 450, "slow", presets, false);
  assert.equal(getTop5Profiles("Example", presets, false)[0].name, "C");
  applyMeasuredLatency("Example", "B", 95, "ok", presets, false);
  const final = applyMeasuredLatency("Example", "A", 0, "failed", presets, false);
  assert.deepEqual(final.map(p => p.name), ["B", "C", "A"]);
  assert.deepEqual(final.map(p => p.measured), [true, true, false]);
});

test("Failover cannot reselect the failed profile even if all alternatives failed before", () => {
  const { reportProfileFailure, applyMeasuredLatency } = ranking();
  for (const name of ["B", "C"]) applyMeasuredLatency("Example", name, 9999, "failed", presets, false);
  const result = reportProfileFailure("Example", "A", presets, false);
  assert.notEqual(result.nextBestProfile, "A");
  assert.deepEqual(result.top5.filter(p => p.isDefault).map(p => p.name), [result.nextBestProfile]);
});

test("Elevation only resumes bypass when requested and never continues during restart", async () => {
  const window = {};
  const { requestAdmin } = load("electronBridge.ts", {}, { window });
  await assert.rejects(requestAdmin(), /администратора/);
  const calls = [];
  let response = { ok: true };
  window.electronAPI = { elevation: { request: async opts => { calls.push(opts); return response; } } };
  assert.equal(await requestAdmin(), false);
  response = { ok: true, already: true };
  assert.equal(await requestAdmin(true), true);
  assert.deepEqual(calls, [{ autostart: false }, { autostart: true }]);
  response = { ok: false, error: "UAC cancelled" };
  await assert.rejects(requestAdmin(), /UAC cancelled/);
});

function api(fetch, requestAdmin) {
  return load("api.ts", {
    "./hostsQueue": load("hostsQueue.ts"),
    "./electronBridge": { getApiBase: () => "http://localhost", requestAdmin },
  }, { fetch });
}

test("HTTP 200 without a confirmed engine, check or tunnel is not success", async () => {
  const core = api(async () => Response.json({ ok: false, error: "rejected" }));
  await assert.rejects(core.startWs(["A"], 300, "none"), /rejected/);
  await assert.rejects(core.stopWs(), /rejected/);
  await assert.rejects(core.fetchCheckSites(["site.test"]), /rejected/);
  await assert.rejects(core.startWarpTunnel({ mode: "proxy" }), /rejected/);
  const incomplete = api(async () => Response.json({ ok: true }));
  await assert.rejects(incomplete.startWs(["A"], 300, "none"), /запуск/);
  await assert.rejects(incomplete.startWarpTunnel({ mode: "proxy" }), /не запустился/);
});

test("WARP distinguishes token errors from missing rights, and proxy needs no elevation", async () => {
  let root = null;
  let prompts = 0;
  let posts = 0;
  const core = api(async (url, opts) => {
    if (opts.method === "POST") {
      posts++;
      return Response.json({ ok: true, running: true });
    }
    return Response.json({ platform: "windows", root, privilege_error: "token error" });
  }, async () => { prompts++; return false; });
  await assert.rejects(core.startWarpTunnel({ mode: "split" }), /token error/);
  assert.equal(prompts, 0);
  root = false;
  await assert.rejects(core.startWarpTunnel({ mode: "full" }), /перезапуска/);
  assert.equal(posts, 0);
  await core.startWarpTunnel({ mode: "proxy" });
  assert.equal(posts, 1);
  assert.equal(prompts, 1);
});
