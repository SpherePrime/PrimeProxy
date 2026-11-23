const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const {
  normalizeWarpMode,
  parseWarpStatusOutput,
  parseWarpSettingsOutput,
  isIpOrCidr,
  isIpRange,
  isExeName,
  buildSplitTunnelCommands,
  buildEndpointCommand,
  createWarpController,
} = require("./warp.cjs");

test("parseWarpStatusOutput: text Disconnected must NOT match connected", () => {
  const res = parseWarpStatusOutput("Status update: Disconnected\nReason: Settings Changed");
  assert.equal(res.connected, false);
  assert.equal(res.connecting, false);
  assert.equal(res.unable, false);
  assert.equal(res.statusText, "Disconnected");
  assert.equal(res.reason, "Settings Changed");
  assert.equal(res.registrationMissing, false);
});

test("parseWarpStatusOutput: text Connected, Connecting, Unable", () => {
  const conn = parseWarpStatusOutput("Status update: Connected\nSuccess");
  assert.equal(conn.connected, true);
  assert.equal(conn.connecting, false);
  assert.equal(conn.unable, false);

  const ing = parseWarpStatusOutput("Status update: Connecting\nReason: Establishing tunnel");
  assert.equal(ing.connected, false);
  assert.equal(ing.connecting, true);
  assert.equal(ing.unable, false);

  const unable = parseWarpStatusOutput("Status update: Unable\nReason: Registration Missing");
  assert.equal(unable.connected, false);
  assert.equal(unable.connecting, false);
  assert.equal(unable.unable, true);
  assert.equal(unable.registrationMissing, true);
});

test("parseWarpStatusOutput: JSON Disconnected, Connected, Connecting, Unable", () => {
  const disc = parseWarpStatusOutput(
    JSON.stringify({ status: "Disconnected", reason: "ManualDisconnect" }),
  );
  assert.equal(disc.connected, false);
  assert.equal(disc.connecting, false);
  assert.equal(disc.unable, false);
  assert.equal(disc.statusText, "Disconnected");
  assert.equal(disc.reason, "ManualDisconnect");

  const conn = parseWarpStatusOutput(JSON.stringify({ status: "Connected" }));
  assert.equal(conn.connected, true);
  assert.equal(conn.connecting, false);
  assert.equal(conn.unable, false);

  const ing = parseWarpStatusOutput(JSON.stringify({ status: "Connecting" }));
  assert.equal(ing.connected, false);
  assert.equal(ing.connecting, true);
  assert.equal(ing.unable, false);

  const unableReg = parseWarpStatusOutput(
    JSON.stringify({ status: "Unable", reason: "RegistrationMissing" }),
  );
  assert.equal(unableReg.connected, false);
  assert.equal(unableReg.unable, true);
  assert.equal(unableReg.registrationMissing, true);
  assert.equal(unableReg.reason, "RegistrationMissing");

  const unableNet = parseWarpStatusOutput(
    JSON.stringify({ status: "Unable", reason: "ConnectivityCheckFailed" }),
  );
  assert.equal(unableNet.connected, false);
  assert.equal(unableNet.unable, true);
  assert.equal(unableNet.registrationMissing, false);
  assert.equal(unableNet.reason, "ConnectivityCheckFailed");
});

test("parseWarpSettingsOutput: JSON WarpProxy, warp, doh, warp+doh, split, protocol", () => {
  const proxy = parseWarpSettingsOutput(
    JSON.stringify({
      settings: {
        operation_mode: { WarpProxy: 40000 },
        split_tunnel_mode: "exclude",
        split_tunnel_hosts: [],
        warp_tunnel_protocol: "masque",
      },
    }),
  );
  assert.equal(proxy.uiMode, "proxy");
  assert.equal(proxy.proxyPort, 40000);
  assert.equal(proxy.tunnelProtocol, "masque");

  const warpFull = parseWarpSettingsOutput(
    JSON.stringify({
      operation_mode: "warp",
      split_tunnel_mode: "exclude",
      split_tunnel_hosts: [],
      warp_tunnel_protocol: "WireGuard",
    }),
  );
  assert.equal(warpFull.uiMode, "warp");
  assert.equal(warpFull.tunnelProtocol, "wireguard");

  const doh = parseWarpSettingsOutput(
    JSON.stringify({
      operation_mode: "doh",
      split_tunnel_hosts: [],
    }),
  );
  assert.equal(doh.uiMode, "doh");

  const dot = parseWarpSettingsOutput(
    JSON.stringify({
      operation_mode: "dot",
      split_tunnel_hosts: [],
    }),
  );
  assert.equal(dot.uiMode, "dot");

  const warpDoh = parseWarpSettingsOutput(
    JSON.stringify({
      operation_mode: "warp+doh",
      split_tunnel_hosts: [],
      override_warp_endpoint: "162.159.193.10:2408",
    }),
  );
  assert.equal(warpDoh.uiMode, "warp+doh");
  assert.equal(warpDoh.endpoint, "162.159.193.10:2408");

  const warpDot = parseWarpSettingsOutput(
    JSON.stringify({
      operation_mode: "WarpWithDnsOverTls",
      split_tunnel_hosts: [],
    }),
  );
  assert.equal(warpDot.uiMode, "warp+dot");

  const tunnelOnly = parseWarpSettingsOutput(
    JSON.stringify({
      operation_mode: "tunnel_only",
      split_tunnel_hosts: [],
    }),
  );
  assert.equal(tunnelOnly.uiMode, "tunnel_only");

  const split = parseWarpSettingsOutput(
    JSON.stringify({
      operation_mode: "warp+doh",
      split_tunnel_mode: "exclude",
      split_tunnel_hosts: ["vk.com", "gosuslugi.ru"],
    }),
  );
  assert.equal(split.uiMode, "split");
  assert.deepEqual(split.splitTunnelHosts, ["vk.com", "gosuslugi.ru"]);
});

test("normalizeWarpMode handles all 7 official modes and variants", () => {
  assert.equal(normalizeWarpMode("warp"), "warp");
  assert.equal(normalizeWarpMode("warp+doh"), "warp+doh");
  assert.equal(normalizeWarpMode("warp_with_doh"), "warp+doh");
  assert.equal(normalizeWarpMode("WarpWithDnsOverHttps"), "warp+doh");
  assert.equal(normalizeWarpMode("warp+dot"), "warp+dot");
  assert.equal(normalizeWarpMode("warp_with_dot"), "warp+dot");
  assert.equal(normalizeWarpMode("WarpWithDnsOverTls"), "warp+dot");
  assert.equal(normalizeWarpMode("proxy"), "proxy");
  assert.equal(normalizeWarpMode("WarpProxy"), "proxy");
  assert.equal(normalizeWarpMode("tunnel_only"), "tunnel_only");
  assert.equal(normalizeWarpMode("TunnelOnly"), "tunnel_only");
  assert.equal(normalizeWarpMode("doh"), "doh");
  assert.equal(normalizeWarpMode("dot"), "dot");
});

test("parseWarpSettingsOutput: text fallback with Warp with DoH, endpoint, and excluded hosts/IPs", () => {
  const parsed = parseWarpSettingsOutput(
    "Operation mode: WarpProxy (port 40005)\nSplit Tunnel Mode: Exclude\nWarp Tunnel Protocol: WireGuard\nEndpoint: 162.159.192.1:2408",
  );
  assert.equal(parsed.uiMode, "proxy");
  assert.equal(parsed.proxyPort, 40005);
  assert.equal(parsed.splitTunnelMode, "exclude");
  assert.equal(parsed.tunnelProtocol, "wireguard");
  assert.equal(parsed.endpoint, "162.159.192.1:2408");

  const warpWithDoh = parseWarpSettingsOutput(
    "Operation mode: Warp with DoH\nSplit Tunnel Mode: Exclude\nEndpoint: (none)\nExcluded hosts:\n  (none)",
  );
  assert.equal(warpWithDoh.uiMode, "warp+doh");
  assert.equal(warpWithDoh.endpoint, null);
  assert.deepEqual(warpWithDoh.splitTunnelHosts, []);

  const textSplit = parseWarpSettingsOutput(
    "Operation mode: Warp with DoT\nSplit Tunnel Mode: Exclude\nExcluded hosts:\n  vk.com\n  gosuslugi.ru\nExcluded IPs:\n  192.168.0.0/16\n  2001:db8::/32",
  );
  assert.equal(textSplit.uiMode, "split");
  assert.deepEqual(textSplit.splitTunnelHosts, ["vk.com", "gosuslugi.ru"]);
  assert.deepEqual(textSplit.splitTunnelIps, ["192.168.0.0/16", "2001:db8::/32"]);
});

test("buildEndpointCommand validates IPv4:port, [IPv6]:port, and auto reset", () => {
  assert.deepEqual(buildEndpointCommand("auto"), ["tunnel", "endpoint", "reset"]);
  assert.deepEqual(buildEndpointCommand(""), ["tunnel", "endpoint", "reset"]);
  assert.deepEqual(buildEndpointCommand("162.159.193.10:2408"), [
    "tunnel",
    "endpoint",
    "set",
    "162.159.193.10:2408",
  ]);
  assert.deepEqual(buildEndpointCommand("[2606:4700:d0::a29f:c001]:2408"), [
    "tunnel",
    "endpoint",
    "set",
    "[2606:4700:d0::a29f:c001]:2408",
  ]);
  assert.equal(buildEndpointCommand("999.1.1.1:2408"), null);
  assert.equal(buildEndpointCommand("not-an-endpoint"), null);
});

test("isIpOrCidr / isIpRange / isExeName", () => {
  assert.equal(isIpOrCidr("1.1.1.1"), true);
  assert.equal(isIpOrCidr("192.168.0.0/16"), true);
  assert.equal(isIpOrCidr("2001:db8::/32"), true);
  assert.equal(isIpOrCidr("::1"), true);
  assert.equal(isIpOrCidr("999.1.1.1"), false);
  assert.equal(isIpOrCidr("10.0.0.0/33"), false);
  assert.equal(isIpOrCidr("youtube.com"), false);

  assert.equal(isIpRange("10.0.0.1 - 10.0.0.255"), true);
  assert.equal(isIpRange("10.0.0.1"), false);

  assert.equal(isExeName("Telegram.exe"), true);
  assert.equal(isExeName("C:\\Program Files\\Discord\\Discord.exe"), true);
  assert.equal(isExeName("telegram.org"), false);
});

test("buildSplitTunnelCommands separates domains, IPs/CIDRs, ranges and rejects .exe", () => {
  const built = buildSplitTunnelCommands([
    "youtube.com",
    "https://vk.com/feed",
    "1.1.1.0/24",
    "2001:db8::/32",
    "10.0.0.1 - 10.0.0.255",
    "Telegram.exe",
    "Discord.exe",
  ]);

  assert.deepEqual(built.hosts, ["youtube.com", "vk.com"]);
  assert.deepEqual(built.ips, ["1.1.1.0/24", "2001:db8::/32"]);
  assert.deepEqual(built.ranges, ["10.0.0.1-10.0.0.255"]);
  assert.equal(built.rejected.length, 2);
  assert.deepEqual(built.commands, [
    ["tunnel", "host", "add", "youtube.com"],
    ["tunnel", "host", "add", "vk.com"],
    ["tunnel", "ip", "add", "1.1.1.0/24"],
    ["tunnel", "ip", "add", "2001:db8::/32"],
    ["tunnel", "ip", "add-range", "10.0.0.1-10.0.0.255"],
  ]);
});

test("controller.setMode('warp') resets split tunnel exclusions before switching mode", async () => {
  const calls = [];
  const controller = createWarpController({
    path,
    fs: { existsSync: (p) => p.includes("warp-cli.exe") },
    execFile: (_cmd, args, _opts, cb) => {
      const cleanArgs = args[0] === "--accept-tos" ? args.slice(1) : args;
      calls.push(cleanArgs);
      if (cleanArgs[0] === "-j" && cleanArgs[1] === "status") {
        cb(null, JSON.stringify({ status: "Disconnected" }), "");
        return;
      }
      if (cleanArgs[0] === "-j" && cleanArgs[1] === "settings") {
        cb(null, JSON.stringify({ operation_mode: "warp", split_tunnel_hosts: [] }), "");
        return;
      }
      cb(null, "Success", "");
    },
    net: {
      createConnection: () => ({
        setTimeout() {},
        once() {},
        destroy() {},
      }),
    },
    fetch: async () => ({ ok: false }),
  });

  const res = await controller.setMode("warp");
  assert.equal(res.ok, true);
  assert.deepEqual(calls.slice(0, 3), [
    ["tunnel", "host", "reset"],
    ["tunnel", "ip", "reset"],
    ["mode", "warp"],
  ]);

  calls.length = 0;
  const resDoh = await controller.setMode("warp+doh");
  assert.equal(resDoh.ok, true);
  assert.deepEqual(calls.slice(0, 3), [
    ["tunnel", "host", "reset"],
    ["tunnel", "ip", "reset"],
    ["mode", "warp+doh"],
  ]);

  calls.length = 0;
  const resEp = await controller.setEndpoint("162.159.193.10:2408");
  assert.equal(resEp.ok, true);
  assert.deepEqual(calls[0], ["tunnel", "endpoint", "set", "162.159.193.10:2408"]);

  calls.length = 0;
  const resEpReset = await controller.setEndpoint("auto");
  assert.equal(resEpReset.ok, true);
  assert.deepEqual(calls[0], ["tunnel", "endpoint", "reset"]);
});

test("controller.setSplitTunnel rejects pure .exe list cleanly", async () => {
  const controller = createWarpController({
    path,
    fs: { existsSync: (p) => p.includes("warp-cli.exe") },
    execFile: (_cmd, _args, _opts, cb) => cb(null, "Success", ""),
  });

  const res = await controller.setSplitTunnel({
    enabled: true,
    domains: ["Telegram.exe", "Discord.exe"],
  });
  assert.equal(res.ok, false);
  assert.match(res.error, /\.exe/i);
  assert.equal(res.rejected.length, 2);
});

test("controller.register deletes existing old registration before creating new one", async () => {
  const calls = [];
  const controller = createWarpController({
    path,
    fs: { existsSync: (p) => p.includes("warp-cli.exe") },
    execFile: (_cmd, args, _opts, cb) => {
      const cleanArgs = args[0] === "--accept-tos" ? args.slice(1) : args;
      calls.push(cleanArgs);
      if (cleanArgs[0] === "-j" && cleanArgs[1] === "status") {
        cb(null, JSON.stringify({ status: "Disconnected" }), "");
        return;
      }
      if (cleanArgs[0] === "-j" && cleanArgs[1] === "settings") {
        cb(null, JSON.stringify({ operation_mode: "warp", split_tunnel_hosts: [] }), "");
        return;
      }
      cb(null, "Success", "");
    },
    net: {
      createConnection: () => ({
        setTimeout() {},
        once() {},
        destroy() {},
      }),
    },
    fetch: async () => ({ ok: false }),
  });

  const res = await controller.register();
  assert.equal(res.ok, true);
  assert.deepEqual(calls.slice(0, 2), [
    ["registration", "delete"],
    ["registration", "new"],
  ]);
});

test("controller.connect automatically deletes old registration if registration new complains", async () => {
  const calls = [];
  let deleted = false;
  let newSucceeded = false;
  const controller = createWarpController({
    path,
    fs: { existsSync: (p) => p.includes("warp-cli.exe") },
    execFile: (_cmd, args, _opts, cb) => {
      const cleanArgs = args[0] === "--accept-tos" ? args.slice(1) : args;
      calls.push(cleanArgs);
      if (cleanArgs[0] === "-j" && cleanArgs[1] === "status") {
        if (!newSucceeded) {
          cb(null, JSON.stringify({ status: "Unable", reason: "RegistrationMissing" }), "");
        } else {
          cb(null, JSON.stringify({ status: "Connected" }), "");
        }
        return;
      }
      if (cleanArgs[0] === "-j" && cleanArgs[1] === "settings") {
        cb(null, JSON.stringify({ operation_mode: "warp", split_tunnel_hosts: [] }), "");
        return;
      }
      if (cleanArgs[0] === "registration" && cleanArgs[1] === "delete") {
        deleted = true;
        cb(null, "Success", "");
        return;
      }
      if (cleanArgs[0] === "registration" && cleanArgs[1] === "new") {
        if (!deleted) {
          cb(
            new Error("exit 1"),
            "",
            'Error: Old registration is still around. Try running: "warp-cli registration delete"',
          );
          return;
        }
        newSucceeded = true;
      }
      cb(null, "Success", "");
    },
    net: {
      createConnection: () => ({
        setTimeout() {},
        once() {},
        destroy() {},
      }),
    },
    fetch: async () => ({ ok: false }),
  });

  const res = await controller.connect();
  assert.equal(res.ok, true);
  assert.equal(deleted, true);
  assert.ok(
    calls.some((c) => c[0] === "registration" && c[1] === "delete"),
    "expected registration delete retry",
  );
});
