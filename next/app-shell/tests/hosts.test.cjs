const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

function load(file, api = {}) {
  const source = fs.readFileSync(path.join(__dirname, "../src", file), "utf8");
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  });
  const exports = {};
  new Function("exports", "require", outputText)(exports, (id) => {
    assert.equal(id, "../../api");
    return api;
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
    queryDns: async () => ({ ok: false, addresses: [] }),
  });
  const { state, bestProvider } = await benchmarkAllDnsForDomains(["site.test"]);
  assert.equal(bestProvider, undefined);
  assert.equal(state.providerId, "auto");
  assert.equal(state.status, "failed");
  assert.equal(state.lastLatencyMs, undefined);
});

test("Each domain uses its own public address and failed DNS never yields loopback", async () => {
  const { resolveHostsRows } = load("components/bypass/targetDns.ts", {
    queryDns: async (name, server) => {
      assert.equal(server, "8.8.8.8");
      return { ok: true, addresses: name === "cdn.test" ? ["8.8.4.4"] : ["127.0.0.2"] };
    },
  });
  const rows = await resolveHostsRows(["site.test", "cdn.test", "missing.test"],
    { lastResolvedIp: "8.8.8.8", providerId: "google" });
  assert.deepEqual([...rows], [["site.test", "8.8.8.8"], ["cdn.test", "8.8.4.4"]]);
});
