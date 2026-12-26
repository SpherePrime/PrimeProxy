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
  await assert.rejects(core.startWs({ names: ["A"] }, 300, "none"), /rejected/);
  await assert.rejects(core.stopWs(), /rejected/);
  await assert.rejects(core.fetchCheckSites(["site.test"]), /rejected/);
  await assert.rejects(core.startWarpTunnel({ mode: "proxy" }), /rejected/);
  const incomplete = api(async () => Response.json({ ok: true }));
  await assert.rejects(incomplete.startWs({ names: ["A"] }, 300, "none"), /запуск/);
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

function siteCatalog() {
  const data = new Map();
  const localStorage = {
    getItem: key => data.get(key) ?? null,
    setItem: (key, value) => data.set(key, value),
    removeItem: key => data.delete(key),
    get length() { return data.size; },
    key: i => [...data.keys()][i],
  };
  const globals = { localStorage, window: new EventTarget() };
  const catalog = load("components/bypass/presetCatalog.ts", {}, globals);
  const sites = load("components/bypass/customServices.ts", {
    "./presetCatalog": catalog, "../../data/hostsServices": load("data/hostsServices.ts"),
  }, globals);
  return { ...catalog, ...sites, data };
}

test("System mode persists independently and sends one strategy without a domain list", async () => {
  const catalog = siteCatalog();
  catalog.saveProfileMode("system");
  assert.equal(catalog.readProfileMode(), "system");
  const body = [];
  const core = api(async (_, options) => {
    body.push(JSON.parse(options.body));
    return Response.json({ ok: true, pid: 44 });
  });
  await core.startWs({ names: ["A"], system_wide: true }, 300, "autohostlist", true);
  assert.deepEqual(body[0], { names: ["A"], system_wide: true, qnum: 300, hostlist_mode: "none", game_filter: true });
  const sites = [{ name: "One", domains: ["a.test", "cdn.a.test"] }, { name: "Two", domains: ["b.test"] }];
  const selection = catalog.selectStrategies({ One: "A", Two: "A" }, sites);
  await core.startWs(selection, 200, "hostlist");
  assert.deepEqual(body[1].names, []);
  assert.deepEqual(body[1].custom_sites, [{ name: "A", domains: sites[0].domains }, { name: "A", domains: sites[1].domains }]);
  assert.deepEqual(catalog.selectStrategies({ YouTube: "A", Discord: "A", One: "A" }, sites), {
    names: ["A"], custom_sites: [{ name: "A", domains: sites[0].domains }],
  });
  assert.throws(() => catalog.selectStrategies({ One: "A" }, [{ name: "One", domains: [] }]), /домены/);
  assert.deepEqual(catalog.buildGroups([{ name: "A", targets: ["Мои сайты", "Discord"] }]).map(g => g.target), ["Discord"]);
});

test("Custom sites normalize URLs and IDNs, reject invalid inputs and import atomically", () => {
  const c = siteCatalog();
  c.addCustomService("", ["https://Example.org:8080/a?b=c", "example.org.", "пример.рф"], "site");
  const [site] = c.readCustomServices();
  assert.equal(site.name, "example.org");
  assert.deepEqual(site.domains, ["example.org", "xn--e1afmkfd.xn--p1ai"]);
  for (const address of ["a", "-a.test", "a..b", "ftp://x.test", "a,b.test", "127.0.0.1", "user:pass@x.test", "*.example.org"]) {
    assert.throws(() => c.normalizeSiteDomain(address), /адрес/);
  }
  assert.throws(() => c.addCustomService("youtube", ["x.test"], "site"), /встроенный/);
  assert.throws(() => c.addCustomService("Other", ["example.org"], "site"), /уже/);
  assert.throws(() => c.addCustomService("App", [], "app", "app.exe"), /домен/);
  assert.equal(c.importCustomServicesJson(JSON.stringify([{ domains: ["a.test"] }, { name: "Example.ORG", domains: ["b.test"] }])).ok, false);
  assert.deepEqual(c.readCustomServices(), [site]);
  assert.equal(c.importCustomServicesJson('{"services":[{"domains":["new.test"]}]}').count, 1);
  assert.equal(c.readCustomServices().length, 2);
});

test("Damaged site data stays intact and legacy names and domains are normalized", () => {
  const c = siteCatalog();
  const key = "primebypass_custom_user_services";
  for (const raw of ["{", "[null]", '[{"name":"Test","domains":[5]}]']) {
    c.data.set(key, raw);
    assert.deepEqual(c.readCustomServices(), []);
    assert.match(c.readSiteCatalog().error, /без изменений/);
    assert.equal(c.importCustomServicesJson('[{"domains":["new.test"]}]').ok, false);
    assert.equal(c.data.get(key), raw);
  }
  c.data.set(key, JSON.stringify([{ name: "YouTube", domains: ["пример.рф"] }, { name: "Browser", kind: "app", domains: [] }]));
  const [site, app] = c.readCustomServices();
  assert.equal(site.name, "YouTube (свой)");
  assert.deepEqual(site.domains, ["xn--e1afmkfd.xn--p1ai"]);
  assert.equal(app.kind, "app");
  c.updateCustomService(app.id, app.name, ["browser.test"], app.kind, "browser.exe");
  assert.deepEqual(c.readCustomServices()[1].domains, ["browser.test"]);
});

test("Rename keeps strategy, switch and exclusions; delete removes settings", () => {
  const c = siteCatalog();
  c.addCustomService("First", ["one.test"], "app", "app.exe");
  const [{ id }] = c.readCustomServices();
  c.saveDefault("First", "B");
  c.saveExcludedTargets(["First"]);
  c.updateCustomService(id, "Second", ["two.test"], "site");
  assert.equal(c.readCustomServices()[0].exePath, undefined);
  assert.deepEqual(c.loadDefaults(), { Second: "B" });
  assert.deepEqual(c.loadEnabled(), { Second: true });
  assert.deepEqual(c.loadExcludedTargets(), ["Second"]);
  c.removeCustomService(id);
  assert.deepEqual(c.loadEnabled(), {});
  assert.deepEqual(c.loadDefaults(), {});
  assert.deepEqual(c.loadExcludedTargets(), []);
});

test("Site checks include user domains beyond the server's 64-domain batch limit", async () => {
  const batches = [];
  const core = api(async (url, opts) => {
    if (opts.method === "POST") {
      batches.push(JSON.parse(opts.body).domains);
      return Response.json({ ok: true, count: batches.at(-1).length, started_at: batches.length });
    }
    return Response.json({ done: true, started_at: batches.length, results: batches.at(-1).map(domain => ({ domain, status: "ok", ms: 5 })) });
  });
  const domains = Array.from({ length: 68 }, (_, i) => `${i}.test`);
  const checked = await core.probeSites([...domains, domains[0]], { timeoutMs: 2000 });
  assert.deepEqual(batches.map(batch => batch.length), [64, 4]);
  assert.deepEqual(checked.map(r => r.domain), domains);
});
