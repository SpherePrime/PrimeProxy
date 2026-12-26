const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

function load(file, dependencies = {}) {
  const source = fs.readFileSync(path.join(__dirname, "../src", file), "utf8");
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  });
  const exports = {};
  new Function("exports", "require", outputText)(exports, (id) => {
    assert.ok(Object.hasOwn(dependencies, id), `Missing dependency: ${id}`);
    return dependencies[id];
  });
  return exports;
}

const { createHostsQueue, limitConcurrency } = load("hostsQueue.ts");

test("Concurrent changes preserve other records and apply in submission order", async () => {
  let records = [["custom.test", "1.1.1.1"]];
  const update = createHostsQueue(async () => ({ managed_rows: records, content: "ok" }),
    async (next, expected) => {
      assert.deepEqual(expected, records);
      records = next;
    });
  let resume;
  const slow = update(() => new Promise(resolve => { resume = resolve; }));
  const fast = update(async () => new Map([["second.test", "8.8.8.8"]]));
  const remove = update(async () => new Map([["first.test", null]]));
  resume(new Map([["first.test", "9.9.9.9"]]));
  await Promise.all([slow, fast, remove]);
  assert.deepEqual(records, [["custom.test", "1.1.1.1"], ["second.test", "8.8.8.8"]]);
});

test("Unreadable hosts and failed saves do not break subsequent requests", async () => {
  let readable = false;
  let writes = 0;
  const update = createHostsQueue(async () => ({ managed_rows: [], content: readable ? "" : null }),
    async () => { if (++writes === 1) throw Error("conflict"); return true; });
  const add = async () => new Map([["a.test", "8.8.8.8"]]);
  await assert.rejects(update(add), /hosts/);
  assert.equal(writes, 0);
  readable = true;
  await assert.rejects(update(add), /conflict/);
  assert.equal(await update(add), true);
  assert.equal(await update(async () => new Map([["absent.test", null]])), null);
  assert.equal(writes, 2);
});

test("Queries are bounded even when a provider fails", async () => {
  const run = limitConcurrency(4);
  let active = 0;
  let peak = 0;
  const results = await Promise.allSettled(Array.from({ length: 16 }, (_, i) => run(async () => {
    peak = Math.max(peak, ++active);
    await new Promise(resolve => setImmediate(resolve));
    active--;
    if (!i) throw Error("DNS");
  })));
  assert.equal(peak, 4);
  assert.equal(results.filter(r => r.status === "fulfilled").length, 15);
});

test("Auto DNS does not invent a winner when every provider fails", async () => {
  const { benchmarkAllDnsForDomains } = load("components/bypass/targetDns.ts", {
    "../../api": { queryDns: async () => ({ ok: false, addresses: [] }) },
  });
  const { state, bestProvider } = await benchmarkAllDnsForDomains(["site.test"]);
  assert.equal(bestProvider, undefined);
  assert.equal(state.providerId, "auto");
  assert.equal(state.status, "failed");
  assert.equal(state.lastLatencyMs, undefined);
});

test("Each domain uses its own public address and failed DNS never yields loopback", async () => {
  const { resolveHostsRows } = load("components/bypass/targetDns.ts", {
    "../../api": {
      queryDns: async (name, server) => {
        assert.equal(server, "8.8.8.8");
        return { ok: true, addresses: name === "cdn.test" ? ["8.8.4.4"] : ["127.0.0.2"] };
      },
    },
  });
  const rows = await resolveHostsRows(["site.test", "cdn.test", "missing.test"],
    { lastResolvedIp: "8.8.8.8", providerId: "google" });
  assert.deepEqual([...rows], [["site.test", "8.8.8.8"], ["cdn.test", "8.8.4.4"]]);
});

const catalog = load("data/hostsServices.ts");
const youtube = catalog.SERVICES.find(service => service.id === "youtube");
const twitch = catalog.SERVICES.find(service => service.id === "twitch");

test("Services use concrete DNS hosts rather than known addressless CDN names", () => {
  const invalid = new Set([
    "ytimg.com", "nflximg.net", "cdninstagram.com", "twimg.com", "tiktokcdn.com", "licdn.com",
    "redditstatic.com", "sc-cdn.net", "discordapp.net", "cdn.viber.com", "slack-edge.com",
    "steamstatic.com", "rbxcdn.com", "scdn.co", "githubusercontent.com", "githubassets.com",
    "media-amazon.com", "ebaystatic.com", "patreonusercontent.com",
  ]);
  assert.ok(youtube.domains.includes("i.ytimg.com"));
  for (const service of catalog.SERVICES) {
    assert.ok(service.domains.length, service.title);
    assert.equal(new Set(service.domains).size, service.domains.length, service.title);
    for (const name of service.domains) {
      assert.match(name, /^(?:[a-z0-9]+(?:-[a-z0-9]+)*\.)+[a-z]{2,}$/);
      assert.ok(!invalid.has(name), `${service.title}: ${name}`);
    }
  }
});

class HostsPermissionError extends Error {}

async function hostsModel({ records = [], queryDns, write, requestAdmin }) {
  const fetchHostsFile = async () => ({ managed_rows: records, content: "ok" });
  const updateHosts = createHostsQueue(fetchHostsFile, async (rows, expected) => {
    await write(rows, expected);
    records = rows;
    return { ok: true, managed_rows: rows };
  });
  const state = [];
  let index = 0;
  const { useHosts } = load("components/hosts/useHosts.ts", {
    react: {
      useState(initial) {
        const key = index++;
        if (!(key in state)) state[key] = initial;
        return [state[key], value => { state[key] = typeof value === "function" ? value(state[key]) : value; }];
      },
      useCallback: fn => fn,
      useMemo: fn => fn(),
      useEffect() {}, // Mount is simulated by the explicit reload below.
    },
    "../../api": { fetchHostsFile, updateHosts, HostsPermissionError },
    "../../electronBridge": { requestAdmin },
    "../../data/hostsServices": catalog,
    "../bypass/targetDns": load("components/bypass/targetDns.ts", { "../../api": { queryDns } }),
  });
  const render = () => {
    index = 0;
    return useHosts();
  };
  await render().reload();
  return render;
}

test("All unresolved domains block adds, loopback repairs and removals together; retry writes once", async () => {
  const records = [["custom.test", "1.1.1.1"], ["I.YTIMG.COM", "127.0.0.2"], ...twitch.domains.map(name => [name, "8.8.8.8"])];
  const failures = new Set(["youtube.com", "m.youtube.com", "youtu.be", "i.ytimg.com"]);
  const queries = [];
  const writes = [];
  const render = await hostsModel({
    records,
    queryDns: async (name, server) => {
      queries.push([name, server]);
      if (failures.has(name)) {
        if (name === "youtube.com") throw Error("DNS timeout");
        if (name === "m.youtube.com") return { ok: true, addresses: ["127.0.0.2"] };
        return { ok: false, addresses: [] };
      }
      return { ok: true, addresses: ["8.8.4.4"] };
    },
    write: (rows, expected) => writes.push({ rows, expected }),
  });
  render().toggleService(twitch);
  render().toggleService(youtube);
  render().setConfirmOpen(true);
  const firstTry = render().apply();
  assert.equal(render().phase, "dns");
  await firstTry;
  const failed = render();
  assert.equal(failed.confirmOpen, false);
  assert.equal(failed.busy, false);
  assert.equal(failed.error, null);
  assert.equal(failed.notice, null);
  assert.deepEqual(failed.unresolved, failures);
  assert.deepEqual(failed.repairs, ["i.ytimg.com"]);
  assert.deepEqual(failed.removed, twitch.domains);
  assert.equal(writes.length, 0);
  failures.clear();
  await failed.apply();
  assert.equal(queries.length, youtube.domains.length * 2);
  assert.ok(queries.every(([, server]) => server === "1.1.1.1"));
  assert.equal(writes.length, 1);
  assert.deepEqual(writes[0].expected, records);
  assert.deepEqual(new Map(writes[0].rows), new Map([records[0], ...youtube.domains.map(name => [name, "8.8.4.4"])]));
  assert.equal(render().unresolved.size, 0);
  assert.equal(render().dirty, false);
  assert.match(render().notice, /записаны/);
});

test("DNS warnings survive search, but not a selection change or hosts reload", async () => {
  const render = await hostsModel({ queryDns: async () => ({ ok: false }) });
  for (const change of [m => m.toggleService(youtube), m => m.fillAll(), m => m.clearAll(), m => m.reload()]) {
    await render().reload();
    render().toggleService(youtube);
    await render().apply();
    render().setSearch("twitch");
    assert.deepEqual(render().unresolved, new Set(youtube.domains));
    await change(render());
    assert.equal(render().unresolved.size, 0);
  }
});

test("A conflict stays visible and only a permission denial requests UAC", async () => {
  let prompts = 0;
  let error = Error("hosts changed externally");
  const render = await hostsModel({
    records: twitch.domains.map(name => [name, "8.8.8.8"]),
    write: async () => { throw error; },
    requestAdmin: async () => { prompts++; throw Error("UAC cancelled"); },
  });
  render().clearAll();
  await render().apply();
  assert.equal(render().error, error.message);
  assert.equal(prompts, 0);
  error = new HostsPermissionError("Access denied");
  await render().apply();
  assert.equal(prompts, 1);
  assert.equal(render().error, "UAC cancelled");
  assert.equal(render().unresolved.size, 0);
  assert.equal(render().dirty, true);
});
