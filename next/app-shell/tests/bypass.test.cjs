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

test("Telegram shares only the selected network and keeps the desktop link local", async () => {
  const { phoneProxyLink } = load("components/telegram/useTgProxy.ts");
  const requests = [];
  const core = api(async (url, opts) => {
    requests.push(JSON.parse(opts.body));
    return Response.json({ ok: true, running: true });
  });
  const ip = "192.168.10.5";
  await core.startTgProxy("0.0.0.0", 1455, "worker.test", ip);
  await core.startTgProxy("127.0.0.1", 1455, "worker.test");
  assert.deepEqual(requests, [
    { host: "0.0.0.0", lan_ip: ip, port: 1455, domain: "worker.test" },
    { host: "127.0.0.1", port: 1455, domain: "worker.test" },
  ]);
  await core.startTgProxy("0.0.0.0", 1455, "worker.test", ip, "192.168.11.20");
  await core.startTgProxy("127.0.0.1", 1455, "worker.test", undefined, "192.168.11.20");
  assert.deepEqual(requests.slice(2), [
    { host: "0.0.0.0", lan_ip: ip, phone_ip: "192.168.11.20", port: 1455, domain: "worker.test" },
    { host: "127.0.0.1", port: 1455, domain: "worker.test" },
  ]);
  const link = "tg://proxy?server=127.0.0.1&port=1455&secret=ddtest";
  const status = { link, host: "0.0.0.0", running: true, lan: { ip } };
  assert.equal(phoneProxyLink(status), "https://t.me/proxy?server=192.168.10.5&port=1455&secret=ddtest");
  assert.equal(status.link, link);
  for (const patch of [{ running: false }, { lan: null }, { host: "127.0.0.1" }, { link: "" }]) {
    assert.equal(phoneProxyLink({ ...status, ...patch }), "");
  }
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

test("Split WARP restores process-only selections separately from DNS rules and keeps exclusions", async () => {
  const catalog = load("components/bypass/presetCatalog.ts");
  assert.deepEqual(catalog.getWarpProcessesForTargets(["Telegram", "Custom", "YouTube"], [
    { name: "Custom", processes: ["Notes.exe", "Telegram.exe"] },
  ]), ["Telegram.exe", "Notes.exe"]);
  let request;
  const localStorage = { getItem: key => key === "primebypass_warp_split_domains" ? '["Telegram.exe","Notes.exe"]' : null };
  const warp = load("components/cloudflare/useCloudflareWarp.ts", {
    "../../electronBridge": { getApiBase: () => "http://localhost" },
    "../bypass/presetCatalog": { loadExcludedApps: () => [{ name: "game.exe" }], readExcludeGames: () => true },
    "../../api": { fetchWarpTunnelStatus: async () => ({ ok: true, running: false }), startWarpTunnel: async body => { request = body; } },
  }, { localStorage });
  await warp.toggleSavedWarp(true);
  assert.deepEqual(request.included_processes, ["Telegram.exe", "Notes.exe"]);
  assert.deepEqual(request.excluded_processes, ["game.exe"]);
  assert.deepEqual(request.domains, []);
  assert.equal(request.mode, "split");
  assert.equal(request.game_filter, true);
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

test("Strategy catalog orders ALT numerically and preserves the exact API names", () => {
  const { strategyCatalog, strategyLabel } = load("components/bypass/strategyCheck.ts");
  const names = ["general ALT13 1.10.3 (game filter)", "general ALT2", "general ALT", "general ALT10"];
  const sorted = strategyCatalog([...names.map(name => ({ name, strategy: true })), { name: "other" }]);
  assert.deepEqual(sorted.map(p => p.name), [names[2], names[1], names[3], names[0]]);
  assert.equal(strategyLabel(names[0]), "ALT13 · 1.10.3");
});

function strategyRig(running = false) {
  const initial = running ? { running, pid: 7, names: [], custom_sites: [{ name: "custom", domains: ["a.test"] }],
    hostlist_mode: "hostlist", game_filter: true, qnum: 700 } : { running, pid: null };
  const session = { status: initial, port: 300, mode: "none", gameFilter: false };
  const controller = new AbortController();
  const domains = ["a.test", "b.test"];
  const starts = [], stops = [], progress = [];
  const rig = { current: initial, controller, starts, stops, progress, domains, session };
  const { WsStartError } = api();
  const core = {
    WsStartError,
    fetchWsStatus: async () => rig.current,
    fetchCheckStatus: async () => ({ started_at: null, done: false }),
    startWs: async (selection, port, mode, filter) => {
      assert.equal(rig.current.running, false);
      starts.push({ selection, port, mode, filter });
      if (selection.names[0] === "invalid") throw new WsStartError("invalid", 400);
      rig.current = { ...selection, running: true, pid: 20 + starts.length };
      return { pid: rig.current.pid };
    },
    stopWs: async pid => {
      assert.equal(pid, rig.current.pid);
      stops.push(pid);
      rig.current = { running: false, pid: null };
    },
    probeSites: async sites => {
      assert.ok(sites.every(site => domains.includes(site)));
      assert.equal(rig.current.system_wide, true);
      const times = rig.times[rig.current.names[0]];
      return sites.map(domain => {
        const ms = times[domains.indexOf(domain)];
        return { domain, status: ms === null ? "blocked" : ms > 2000 ? "slow" : "ok", ms };
      });
    },
  };
  const actions = load("components/bypass/strategyCheck.ts", { "../../api": core }, { setTimeout: fn => fn() });
  rig.run = times => {
    rig.times = times;
    return actions.compareStrategies(Object.keys(times).map(name => ({ name })), domains, session,
      controller.signal, (name, index) => progress.push([name, index]));
  };
  rig.apply = name => actions.applyStrategy(name, session);
  rig.api = core;
  return rig;
}

test("Top three prioritize reachability over average latency, ignore failed launches and restore custom sessions", async () => {
  const rig = strategyRig(true);
  const result = await rig.run({ bad: [null, null], invalid: [], partial: [1, null], slow: [40, 2200], b: [20, 20], a: [5, 25] });
  assert.deepEqual(result.top, [
    { name: "a", opened: 2, ms: 15 }, { name: "b", opened: 2, ms: 20 }, { name: "slow", opened: 2, ms: 1120 },
  ]);
  assert.equal(result.failed, 1);
  assert.equal(rig.progress.length, 6);
  assert.deepEqual(rig.stops, [7, 21, 23, 24, 25, 26]);
  assert.deepEqual(rig.current.custom_sites, [{ name: "custom", domains: ["a.test"] }]);
  assert.deepEqual(rig.starts.at(-1), { selection: rig.starts.at(-1).selection, port: 700, mode: "hostlist", filter: true });
});

test("System games avoid shared infrastructure, include Steam and Epic and honor custom apps", () => {
  const { systemExclusions, isGameTarget, mapExeToCatalogTarget } = load("components/bypass/presetCatalog.ts");
  const sites = [{ name: "My app", domains: ["app.test"], processes: ["example.exe"] }];
  assert.equal(isGameTarget("Twitch"), false);
  assert.equal(mapExeToCatalogTarget("EXAMPLE.EXE", sites), "My app");
  const suffixes = systemExclusions(new Set(["My app", "Steam"]), true, sites);
  for (const suffix of ["steampowered.com", "steamcontent.com", "epicgames.com", "app.test"]) assert.ok(suffixes.includes(suffix));
  for (const suffix of ["amazonaws.com", "akamaihd.net", "microsoft.com", "live.com", "twitch.tv"]) assert.ok(!suffixes.includes(suffix));
  assert.deepEqual(systemExclusions(new Set(), false, sites), []);
  assert.equal(new Set(suffixes).size, suffixes.length);
});

test("Exclusions apply to testing and winning ALT; retry only failed sites and reject HTTP 451/5xx", async () => {
  const rig = strategyRig(true);
  rig.session.excludedDomains = ["steampowered.com"];
  const calls = [];
  rig.api.probeSites = async sites => {
    calls.push(sites);
    return sites.map(domain => ({ domain, status: "ok", ms: 73, detail: domain === "a.test" ? "HTTP 200" : calls.length === 1 ? "HTTP 451" : "HTTP 503" }));
  };
  const result = await rig.run({ a: [] });
  assert.deepEqual(calls, [rig.domains, ["b.test"]]);
  assert.equal(result.top[0].opened, 1);
  assert.deepEqual(rig.starts[0].selection.excluded_domains, rig.session.excludedDomains);
  const apply = strategyRig(true);
  apply.session.excludedDomains = rig.session.excludedDomains;
  await apply.apply("a");
  assert.deepEqual(apply.current.excluded_domains, rig.session.excludedDomains);
});

test("Ranking charges each missing site one probe timeout", async () => {
  const rig = strategyRig();
  while (rig.domains.length < 34) rig.domains.push(`${rig.domains.length}.test`);
  const latencies = (count, ms) => Array.from({ length: 34 }, (_, i) => i < count ? ms : null);
  const result = await rig.run({ ALT9: latencies(28, 605), ALT3: latencies(27, 446), fast: latencies(10, 30) });
  assert.deepEqual(result.top.map(t => t.name), ["ALT3", "ALT9", "fast"]);
});

test("No placeholders for blocked strategies; a rejected catalog is not a network result", async () => {
  const rig = strategyRig();
  assert.deepEqual((await rig.run({ bad: [null, null] })).top, []);
  assert.deepEqual((await rig.run({ a: [null, 100] })).top, [{ name: "a", opened: 1, ms: 100 }]);
  await assert.rejects(rig.run({ invalid: [] }), /не запустились/);
  assert.equal(rig.current.running, false);
});

test("Cancellation and probe errors release only the owned PID and resume the original session", async () => {
  for (const cancel of [true, false]) {
    const rig = strategyRig(true);
    rig.api.probeSites = async () => {
      if (!cancel) throw new Error("probe failed");
      rig.controller.abort();
      return [];
    };
    await assert.rejects(rig.run({ a: [], b: [] }), cancel ? { name: "AbortError" } : /probe failed/);
    assert.deepEqual(rig.stops, [7, 21]);
    assert.equal(rig.current.custom_sites[0].name, "custom");
  }
  const rig = strategyRig();
  rig.api.probeSites = async () => { rig.current = { running: true, pid: 51 }; return []; };
  await assert.rejects(rig.run({ a: [] }), /другой процесс/);
  assert.deepEqual(rig.stops, []);
});

test("A failed status poll still requests cleanup with the test PID", async () => {
  const rig = strategyRig();
  rig.api.probeSites = async () => {
    rig.api.fetchWsStatus = async () => { throw new Error("offline"); };
    return [];
  };
  await assert.rejects(rig.run({ a: [] }), /offline/);
  assert.deepEqual(rig.stops, [21]);
});

test("Applying a winner preserves power state and rolls back a failed switch", async () => {
  const off = strategyRig();
  await off.apply("a");
  assert.equal(off.starts.length, 0);
  const on = strategyRig(true);
  await on.apply("a");
  assert.deepEqual(on.starts[0].selection, { names: ["a"], system_wide: true });
  const fail = strategyRig(true);
  await assert.rejects(fail.apply("invalid"), /invalid/);
  assert.equal(fail.current.custom_sites[0].name, "custom");
});

test("PID guard is sent only for scoped stops; partial probe batches are rejected", async () => {
  const calls = [];
  const core = api(async url => {
    calls.push(url);
    return Response.json({ ok: true, done: true, started_at: 4, results: [] });
  });
  await core.stopWs(42);
  await core.stopWs();
  assert.deepEqual(calls, ["http://localhost/api/ws/stop?pid=42", "http://localhost/api/ws/stop"]);
  await assert.rejects(core.probeSites(["a.test"], { timeoutMs: 2000 }), /Нет результата/);
});
