const defaultChildProcess = require("child_process");
const defaultFs = require("fs");
const defaultPath = require("path");
const defaultNet = require("net");

const DEFAULT_PROXY_PORT = 40000;
const VALID_WARP_MODES = [
  "warp",
  "warp+doh",
  "warp+dot",
  "proxy",
  "tunnel_only",
  "doh",
  "dot",
  "split",
];

function normalizeWarpMode(operationMode) {
  const op = String(operationMode || "")
    .trim()
    .toLowerCase()
    .replace(/[\s_-]/g, "");

  if (!op) return null;
  if (op === "warpproxy" || op === "proxy") return "proxy";
  if (op === "warp+doh" || op === "warpwithdoh" || op === "warpwithdnsoverhttps") return "warp+doh";
  if (op === "warp+dot" || op === "warpwithdot" || op === "warpwithdnsovertls") return "warp+dot";
  if (op === "doh" || op === "dnsoverhttps") return "doh";
  if (op === "dot" || op === "dnsovertls") return "dot";
  if (op === "tunnelonly" || op === "warpwithoutdns") return "tunnel_only";
  if (op === "warp") return "warp";
  if (op === "split") return "split";
  return null;
}

function extractReasonText(reason) {
  if (!reason) return undefined;
  if (typeof reason === "string") {
    const trimmed = reason.trim();
    return trimmed || undefined;
  }
  if (typeof reason === "object") {
    if (typeof reason.reason === "string") return reason.reason.trim() || undefined;
    if (typeof reason.message === "string") return reason.message.trim() || undefined;
    const keys = Object.keys(reason);
    if (keys.length === 1) {
      const inner = reason[keys[0]];
      if (inner && typeof inner === "object") {
        const sub = extractReasonText(inner);
        return sub ? `${keys[0]}: ${sub}` : keys[0];
      }
      return inner ? `${keys[0]}: ${String(inner)}` : keys[0];
    }
    return JSON.stringify(reason);
  }
  return String(reason);
}

function tryParseJson(raw) {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch (_) {
    const start = trimmed.indexOf("{");
    const end = trimmed.lastIndexOf("}");
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(trimmed.slice(start, end + 1));
      } catch (_) {
        return null;
      }
    }
    return null;
  }
}

function hasRegistrationMissingText(text) {
  return /registration\s*missing|missing\s*registration|no\s*registration|not\s*registered|registration\s+is\s+missing|registrationmissing/i.test(
    String(text || ""),
  );
}

/**
 * Разбирает вывод `warp-cli -j status` или текстовый `warp-cli status`.
 */
function parseWarpStatusOutput(stdout, stderr = "") {
  const outStr = String(stdout || "").trim();
  const errStr = String(stderr || "").trim();
  const combined = `${outStr}\n${errStr}`.trim();

  const json = tryParseJson(outStr);
  if (json && typeof json === "object" && ("status" in json || "Status" in json)) {
    const rawStatus = json.status !== undefined ? json.status : json.Status;
    let statusName = "";
    let nestedReason;

    if (typeof rawStatus === "string") {
      statusName = rawStatus.trim();
    } else if (rawStatus && typeof rawStatus === "object") {
      const keys = Object.keys(rawStatus);
      if (keys.length > 0) {
        statusName = keys[0];
        nestedReason = extractReasonText(rawStatus[keys[0]]);
      }
    }

    const reason =
      extractReasonText(json.reason) ||
      extractReasonText(json.Reason) ||
      nestedReason ||
      extractReasonText(json.error) ||
      extractReasonText(json.message);

    const lower = statusName.toLowerCase();
    const connected = lower === "connected";
    const connecting = lower === "connecting";
    const unable = lower === "unable";
    const registrationMissing = hasRegistrationMissingText(`${statusName} ${reason || ""} ${errStr}`);

    return {
      connected,
      connecting,
      unable,
      statusText: statusName || (connected ? "Connected" : connecting ? "Connecting" : unable ? "Unable" : "Disconnected"),
      reason,
      registrationMissing,
    };
  }

  // Текстовый фолбэк: строгая проверка границ слов, чтобы "disconnected" никогда не совпал с "connected".
  const statusLineMatch = combined.match(/^\s*status(?:\s+update)?\s*:\s*([^\r\n]+)/im);
  const reasonMatch = combined.match(/^\s*reason\s*:\s*([^\r\n]+)/im);
  const statusTarget = statusLineMatch ? statusLineMatch[1].trim() : combined;
  const reason = reasonMatch ? reasonMatch[1].trim() : undefined;

  const isDisconnected = /\bdisconnected\b/i.test(statusTarget);
  const isConnecting = !isDisconnected && /\bconnecting\b/i.test(statusTarget);
  const isUnable = !isDisconnected && !isConnecting && /\bunable\b/i.test(statusTarget);
  const isConnected =
    !isDisconnected &&
    !isConnecting &&
    !isUnable &&
    /\bconnected\b/i.test(statusTarget);

  const statusText = isDisconnected
    ? "Disconnected"
    : isConnecting
      ? "Connecting"
      : isUnable
        ? "Unable"
        : isConnected
          ? "Connected"
          : statusLineMatch
            ? statusTarget
            : "Unknown";

  const registrationMissing = hasRegistrationMissingText(`${combined}`);

  return {
    connected: isConnected,
    connecting: isConnecting,
    unable: isUnable,
    statusText,
    reason,
    registrationMissing,
  };
}

function normalizeSplitHostItem(item) {
  if (!item) return "";
  if (typeof item === "string") return item.trim();
  if (typeof item === "object") {
    return String(item.host || item.domain || item.name || "").trim();
  }
  return "";
}

function normalizeSplitIpItem(item) {
  if (!item) return "";
  if (typeof item === "string") return item.trim();
  if (typeof item === "object") {
    if (item.address && item.netmask) return `${item.address}/${item.netmask}`.trim();
    if (item.cidr) return String(item.cidr).trim();
    if (item.ip) return String(item.ip).trim();
    if (item.start && item.end) return `${item.start}-${item.end}`.trim();
  }
  return "";
}

function mapOperationModeToUiMode(operationMode, splitTunnelMode, splitTunnelHosts, splitTunnelIps) {
  const baseMode = normalizeWarpMode(operationMode);
  if (!baseMode) return null;

  if (
    baseMode === "warp" ||
    baseMode === "warp+doh" ||
    baseMode === "warp+dot" ||
    baseMode === "tunnel_only" ||
    baseMode === "split"
  ) {
    if (
      (Array.isArray(splitTunnelHosts) && splitTunnelHosts.length > 0) ||
      (Array.isArray(splitTunnelIps) && splitTunnelIps.length > 0) ||
      splitTunnelMode === "include"
    ) {
      return "split";
    }
    return baseMode;
  }
  return baseMode;
}

function normalizeEndpointValue(raw) {
  if (!raw) return null;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed || /^(?:none|\(none\)|auto|default|null|-)$/i.test(trimmed)) {
      return null;
    }
    return trimmed;
  }
  if (typeof raw === "object") {
    if (typeof raw.endpoint === "string") return normalizeEndpointValue(raw.endpoint);
    if (raw.ip && raw.port) return `${raw.ip}:${raw.port}`;
  }
  return null;
}

function parseTextListSection(outStr, headerRegex) {
  const lines = String(outStr || "").split(/\r?\n/);
  const items = [];
  let inSection = false;

  for (const rawLine of lines) {
    const match = rawLine.match(headerRegex);
    if (match) {
      inSection = true;
      const inline = (match[1] || "").trim();
      if (inline && !/^(?:none|\(none\)|empty|-|\[\])$/i.test(inline)) {
        for (const part of inline.split(/[,;]+/)) {
          const val = part.trim();
          if (val && !/^(?:none|\(none\)|empty|-)$/i.test(val)) {
            items.push(val);
          }
        }
      }
      continue;
    }

    if (!inSection) continue;

    const trimmed = rawLine.trim();
    if (!trimmed) {
      inSection = false;
      continue;
    }

    // Останавливаемся на следующем заголовке вида "Some key: value" (кроме IPv6 с ::)
    if (/^[A-Za-z][A-Za-z0-9\s_-]*:\s*/.test(trimmed) && !/^[0-9a-fA-F:]+(\/\d+)?$/.test(trimmed)) {
      inSection = false;
      continue;
    }

    const cleaned = trimmed.replace(/^[-*]\s+/, "").trim();
    if (cleaned && !/^(?:none|\(none\)|empty|-)$/i.test(cleaned)) {
      items.push(cleaned);
    }
  }

  return items;
}

/**
 * Разбирает вывод `warp-cli -j settings list` или текстовый `warp-cli settings list`.
 */
function parseWarpSettingsOutput(stdout) {
  const outStr = String(stdout || "").trim();
  const json = tryParseJson(outStr);

  if (json && typeof json === "object") {
    const s = json.settings && typeof json.settings === "object" ? json.settings : json;
    let operationMode = null;
    let proxyPort = Number(s.proxy_port || s.proxyPort) || DEFAULT_PROXY_PORT;

    const rawOp = s.operation_mode !== undefined ? s.operation_mode : s.operationMode;
    if (typeof rawOp === "string") {
      operationMode = rawOp.trim();
    } else if (rawOp && typeof rawOp === "object") {
      const keys = Object.keys(rawOp);
      if (keys.length > 0) {
        operationMode = keys[0];
        const inner = rawOp[keys[0]];
        if (typeof inner === "number" && inner > 0) {
          proxyPort = inner;
        } else if (inner && typeof inner === "object" && typeof inner.port === "number" && inner.port > 0) {
          proxyPort = inner.port;
        }
      }
    }

    const rawSplitMode =
      s.split_tunnel_mode ||
      s.splitTunnelMode ||
      (s.split_tunnel && s.split_tunnel.mode) ||
      "exclude";
    const splitTunnelMode =
      String(rawSplitMode).toLowerCase() === "include" ? "include" : "exclude";

    const rawHosts =
      s.split_tunnel_hosts ||
      s.excluded_hosts ||
      (s.split_tunnel && s.split_tunnel.hosts) ||
      [];
    const splitTunnelHosts = Array.isArray(rawHosts)
      ? rawHosts.map(normalizeSplitHostItem).filter(Boolean)
      : [];

    const rawIps =
      s.split_tunnel_ips ||
      s.excluded_ips ||
      (s.split_tunnel && s.split_tunnel.ips) ||
      [];
    const splitTunnelIps = Array.isArray(rawIps)
      ? rawIps.map(normalizeSplitIpItem).filter(Boolean)
      : [];

    const rawProtocol = s.warp_tunnel_protocol || s.tunnel_protocol || s.protocol;
    let tunnelProtocol;
    if (typeof rawProtocol === "string") {
      const lowerProto = rawProtocol.trim().toLowerCase();
      if (lowerProto === "masque" || lowerProto === "wireguard") {
        tunnelProtocol = lowerProto;
      }
    }

    const rawEndpoint =
      s.override_warp_endpoint !== undefined
        ? s.override_warp_endpoint
        : s.overrideWarpEndpoint !== undefined
          ? s.overrideWarpEndpoint
          : s.custom_endpoint !== undefined
            ? s.custom_endpoint
            : s.endpoint;
    const endpoint = normalizeEndpointValue(rawEndpoint);

    const uiMode = mapOperationModeToUiMode(
      operationMode,
      splitTunnelMode,
      splitTunnelHosts,
      splitTunnelIps,
    );

    return {
      operationMode,
      uiMode,
      proxyPort,
      splitTunnelMode,
      splitTunnelHosts,
      splitTunnelIps,
      tunnelProtocol,
      endpoint,
      raw: json,
    };
  }

  // Текстовый фолбэк
  let operationMode = null;
  let proxyPort = DEFAULT_PROXY_PORT;
  let splitTunnelMode = "exclude";
  let tunnelProtocol;
  let endpoint = null;
  const splitTunnelHosts = parseTextListSection(
    outStr,
    /^\s*(?:excluded|split[\s_-]*tunnel)\s+hosts?\s*:\s*(.*)$/i,
  );
  const splitTunnelIps = parseTextListSection(
    outStr,
    /^\s*(?:excluded|split[\s_-]*tunnel)\s+ips?\s*:\s*(.*)$/i,
  );

  const opMatch = outStr.match(/^\s*(?:operation\s+mode|mode)\s*:\s*([^\r\n(]+)(?:\((?:port\s*)?(\d+)\))?/im);
  if (opMatch) {
    operationMode = opMatch[1].trim();
    if (opMatch[2]) {
      const p = Number(opMatch[2]);
      if (p > 0 && p <= 65535) proxyPort = p;
    }
  }

  const portMatch = outStr.match(/^\s*proxy\s+port\s*:\s*(\d+)/im);
  if (portMatch) {
    const p = Number(portMatch[1]);
    if (p > 0 && p <= 65535) proxyPort = p;
  }

  const splitModeMatch = outStr.match(/^\s*split\s+tunnel\s+mode\s*:\s*(include|exclude)/im);
  if (splitModeMatch) {
    splitTunnelMode = splitModeMatch[1].toLowerCase() === "include" ? "include" : "exclude";
  }

  const protoMatch = outStr.match(/^\s*(?:warp\s+)?tunnel\s+protocol\s*:\s*(masque|wireguard)/im);
  if (protoMatch) {
    tunnelProtocol = protoMatch[1].toLowerCase();
  }

  const endpointMatch = outStr.match(
    /^\s*(?:override[\s_-]*warp[\s_-]*endpoint|custom[\s_-]*endpoint|endpoint)\s*:\s*([^\r\n]+)/im,
  );
  if (endpointMatch) {
    endpoint = normalizeEndpointValue(endpointMatch[1]);
  }

  const uiMode = mapOperationModeToUiMode(
    operationMode,
    splitTunnelMode,
    splitTunnelHosts,
    splitTunnelIps,
  );

  return {
    operationMode,
    uiMode,
    proxyPort,
    splitTunnelMode,
    splitTunnelHosts,
    splitTunnelIps,
    tunnelProtocol,
    endpoint,
    raw: outStr || null,
  };
}

function isValidIpv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

function isValidIpv6(ip) {
  if (!ip.includes(":")) return false;
  return /^[0-9a-fA-F:]+$/.test(ip) && ip.split(":").length >= 3;
}

function isIpOrCidr(entry) {
  const s = String(entry || "").trim();
  if (!s) return false;

  const slashIdx = s.indexOf("/");
  if (slashIdx !== -1) {
    const addr = s.slice(0, slashIdx);
    const prefixStr = s.slice(slashIdx + 1);
    if (!/^\d{1,3}$/.test(prefixStr)) return false;
    const prefix = Number(prefixStr);
    if (isValidIpv4(addr)) return prefix >= 0 && prefix <= 32;
    if (isValidIpv6(addr)) return prefix >= 0 && prefix <= 128;
    return false;
  }

  return isValidIpv4(s) || isValidIpv6(s);
}

function isIpRange(entry) {
  const s = String(entry || "").trim();
  const parts = s.split(/\s*-\s*/);
  if (parts.length !== 2) return false;
  return (
    (isValidIpv4(parts[0]) && isValidIpv4(parts[1])) ||
    (isValidIpv6(parts[0]) && isValidIpv6(parts[1]))
  );
}

function isExeName(entry) {
  const s = String(entry || "").trim();
  if (!s) return false;
  return /\.exe$/i.test(s);
}

function normalizeHostEntry(entry) {
  let s = String(entry || "").trim();
  s = s.replace(/^https?:\/\//i, "");
  const slashIdx = s.indexOf("/");
  if (slashIdx >= 0) s = s.slice(0, slashIdx);
  s = s.replace(/\.+$/, "");
  return s.toLowerCase();
}

function buildSplitTunnelCommands(entries = []) {
  const commands = [];
  const hosts = [];
  const ips = [];
  const ranges = [];
  const rejected = [];
  const seen = new Set();

  for (const rawEntry of Array.isArray(entries) ? entries : []) {
    const trimmed = String(rawEntry || "").trim();
    if (!trimmed) continue;

    if (isExeName(trimmed)) {
      rejected.push({
        value: trimmed,
        reason:
          "Клиент Cloudflare WARP не поддерживает раздельное туннелирование по .exe-файлам. Используйте домены/IP или режим SOCKS5-прокси.",
      });
      continue;
    }

    if (isIpRange(trimmed)) {
      const normalized = trimmed.replace(/\s*-\s*/, "-");
      if (seen.has(normalized)) continue;
      seen.add(normalized);
      ranges.push(normalized);
      commands.push(["tunnel", "ip", "add-range", normalized]);
      continue;
    }

    if (isIpOrCidr(trimmed)) {
      if (seen.has(trimmed)) continue;
      seen.add(trimmed);
      ips.push(trimmed);
      commands.push(["tunnel", "ip", "add", trimmed]);
      continue;
    }

    const host = normalizeHostEntry(trimmed);
    if (!host || /\s/.test(host) || host.startsWith("-") || /[\\:]/.test(host) || !host.includes(".")) {
      rejected.push({
        value: trimmed,
        reason: `Некорректная запись «${trimmed}»: укажите домен (например, youtube.com) или IP/CIDR (например, 1.1.1.0/24).`,
      });
      continue;
    }

    if (seen.has(host)) continue;
    seen.add(host);
    hosts.push(host);
    commands.push(["tunnel", "host", "add", host]);
  }

  return { commands, hosts, ips, ranges, rejected };
}

function buildEndpointCommand(endpoint) {
  const trimmed = String(endpoint || "").trim();
  if (!trimmed || /^(auto|reset|default|none|\(none\))$/i.test(trimmed)) {
    return ["tunnel", "endpoint", "reset"];
  }

  // IPv4:port
  const v4Match = trimmed.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
  if (v4Match) {
    const port = Number(v4Match[2]);
    if (isValidIpv4(v4Match[1]) && port >= 1 && port <= 65535) {
      return ["tunnel", "endpoint", "set", trimmed];
    }
    return null;
  }

  // [IPv6]:port
  const v6Match = trimmed.match(/^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/);
  if (v6Match) {
    const port = Number(v6Match[2]);
    if (isValidIpv6(v6Match[1]) && port >= 1 && port <= 65535) {
      return ["tunnel", "endpoint", "set", trimmed];
    }
    return null;
  }

  return null;
}

function parseTraceText(text) {
  const result = {};
  for (const line of String(text || "").split("\n")) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      result[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  return result;
}

function createWarpController(deps = {}) {
  const execFile = deps.execFile || defaultChildProcess.execFile;
  const fs = deps.fs || defaultFs;
  const path = deps.path || defaultPath;
  const net = deps.net || defaultNet;
  const app = deps.app;
  const shell = deps.shell;
  const loadSettings = deps.loadSettings || (() => ({ warpMode: "proxy" }));
  const saveSettings = deps.saveSettings || (() => true);
  const onStateChanged = deps.onStateChanged || (() => undefined);
  const fetchFn = deps.fetch || globalThis.fetch;
  const corePort = Number(deps.corePort || process.env.PRIMECORE_PORT || 7290) || 7290;

  let cachedMode = (loadSettings() && loadSettings().warpMode) || "proxy";
  let cachedConnected = false;

  function findWarpCli() {
    const candidates = [
      path.join(process.env.ProgramFiles || "C:\\Program Files", "Cloudflare", "Cloudflare WARP", "warp-cli.exe"),
      path.join(process.env["ProgramFiles(x86)"] || "C:\\Program Files (x86)", "Cloudflare", "Cloudflare WARP", "warp-cli.exe"),
    ];
    if (process.env.LOCALAPPDATA) {
      candidates.push(
        path.join(process.env.LOCALAPPDATA, "Cloudflare", "Cloudflare WARP", "warp-cli.exe"),
      );
    }
    for (const c of candidates) {
      try {
        if (fs.existsSync(c)) return c;
      } catch (_) {}
    }
    return null;
  }

  function execRaw(cmd, args, timeout = 10000) {
    return new Promise((resolve) => {
      execFile(cmd, args, { windowsHide: true, timeout }, (err, stdout, stderr) => {
        const out = (stdout || "").toString().trim();
        const errOut = (stderr || "").toString().trim();
        if (err) {
          resolve({
            ok: false,
            error: errOut || out || (err.message || "Ошибка выполнения warp-cli").trim(),
            stdout: out,
            stderr: errOut,
          });
        } else {
          resolve({ ok: true, stdout: out, stderr: errOut });
        }
      });
    });
  }

  async function execWarpCli(args, options = {}) {
    const cliPath = findWarpCli();
    if (!cliPath) {
      return {
        ok: false,
        notInstalled: true,
        error: "Служба Cloudflare WARP не обнаружена в системе Windows.",
        stdout: "",
        stderr: "",
      };
    }

    const timeout = options.timeout || 10000;
    const first = await execRaw(cliPath, ["--accept-tos", ...args], timeout);
    if (first.ok) return first;

    const second = await execRaw(cliPath, args, timeout);
    return second;
  }

  async function fetchCloudflareTrace() {
    if (!fetchFn) return null;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 3500);
    try {
      const res = await fetchFn("https://www.cloudflare.com/cdn-cgi/trace", { signal: controller.signal });
      if (!res.ok) return null;
      const text = await res.text();
      return parseTraceText(text);
    } catch {
      return null;
    } finally {
      clearTimeout(timeout);
    }
  }

  async function fetchProxyTrace(proxyPort) {
    if (!fetchFn || !proxyPort) return null;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 3500);
    try {
      const res = await fetchFn(
        `http://127.0.0.1:${corePort}/api/warp/trace?proxy_port=${encodeURIComponent(proxyPort)}`,
        { signal: controller.signal },
      );
      if (!res.ok) return null;
      const data = await res.json();
      if (!data || !data.ok) return null;
      return {
        ip: data.ip || undefined,
        colo: data.colo || undefined,
        warp: data.warp || undefined,
        loc: data.loc || undefined,
        latency_ms: typeof data.latency_ms === "number" ? data.latency_ms : undefined,
        via_proxy: Boolean(data.via_proxy),
        ok: true,
      };
    } catch {
      return null;
    } finally {
      clearTimeout(timeout);
    }
  }

  function checkLocalPort(port, host = "127.0.0.1", timeoutMs = 300) {
    return new Promise((resolve) => {
      let settled = false;
      const finish = (ok) => {
        if (settled) return;
        settled = true;
        resolve(ok);
      };
      try {
        const socket = net.createConnection({ port, host });
        socket.setTimeout(timeoutMs);
        socket.once("connect", () => {
          socket.destroy();
          finish(true);
        });
        socket.once("timeout", () => {
          socket.destroy();
          finish(false);
        });
        socket.once("error", () => {
          socket.destroy();
          finish(false);
        });
      } catch {
        finish(false);
      }
    });
  }

  async function readCliStatus() {
    let statusRes = await execWarpCli(["-j", "status"]);
    if (!statusRes.ok && !tryParseJson(statusRes.stdout)) {
      statusRes = await execWarpCli(["status"]);
    }
    return parseWarpStatusOutput(statusRes.stdout, statusRes.stderr || statusRes.error);
  }

  async function readCliSettings() {
    let settingsRes = await execWarpCli(["-j", "settings", "list"]);
    if (!settingsRes.ok && !tryParseJson(settingsRes.stdout)) {
      settingsRes = await execWarpCli(["settings", "list"]);
    }
    return parseWarpSettingsOutput(settingsRes.stdout);
  }

  function emitState(state) {
    cachedConnected = Boolean(state.connected);
    if (state.mode) cachedMode = state.mode;
    try {
      onStateChanged(state);
    } catch (_) {}
  }

  async function getStatus(options = {}) {
    const cli = findWarpCli();
    if (!cli) {
      const trace = await fetchCloudflareTrace();
      cachedConnected = false;
      return {
        installed: false,
        connected: false,
        connecting: false,
        mode: cachedMode,
        proxyPort: DEFAULT_PROXY_PORT,
        proxyListening: false,
        trace: trace || undefined,
        message: "Служба Cloudflare WARP не обнаружена в системе Windows.",
      };
    }

    const [trace, statusParsed, settingsParsed] = await Promise.all([
      options.skipTrace ? Promise.resolve(null) : fetchCloudflareTrace(),
      readCliStatus(),
      readCliSettings(),
    ]);

    const mode = settingsParsed.uiMode || cachedMode || "proxy";
    const proxyPort = settingsParsed.proxyPort || DEFAULT_PROXY_PORT;
    const [proxyListening, proxyTrace] = await Promise.all([
      mode === "proxy" ? checkLocalPort(proxyPort, "127.0.0.1") : Promise.resolve(false),
      !options.skipTrace && mode === "proxy" && statusParsed.connected
        ? fetchProxyTrace(proxyPort)
        : Promise.resolve(null),
    ]);

    cachedConnected = Boolean(statusParsed.connected);
    cachedMode = mode;

    const result = {
      installed: true,
      connected: statusParsed.connected,
      connecting: statusParsed.connecting,
      unable: statusParsed.unable,
      mode,
      proxyPort,
      proxyListening,
      protocol: settingsParsed.tunnelProtocol,
      endpoint: settingsParsed.endpoint || null,
      splitTunnelMode: settingsParsed.splitTunnelMode,
      splitHosts: [...settingsParsed.splitTunnelHosts, ...settingsParsed.splitTunnelIps],
      reason: statusParsed.reason,
      registrationMissing: statusParsed.registrationMissing,
      trace: trace || undefined,
      proxyTrace: proxyTrace || undefined,
      error: statusParsed.unable && statusParsed.reason ? statusParsed.reason : undefined,
    };

    if (options.notify) {
      emitState(result);
    }

    return result;
  }

  function isOldRegistrationError(res) {
    const text = `${res?.error || ""} ${res?.stdout || ""} ${res?.stderr || ""}`;
    return /old registration|registration delete/i.test(text);
  }

  async function createFreshRegistration(forceDelete = false) {
    if (forceDelete) {
      await execWarpCli(["registration", "delete"]).catch(() => undefined);
    }
    let res = await execWarpCli(["registration", "new"]);
    if (!res.ok && isOldRegistrationError(res)) {
      await execWarpCli(["registration", "delete"]).catch(() => undefined);
      res = await execWarpCli(["registration", "new"]);
    }
    return res;
  }

  async function ensureRegistration() {
    const regCheck = await execWarpCli(["registration", "show"]);
    if (regCheck.ok && !hasRegistrationMissingText(regCheck.stdout)) {
      return { ok: true };
    }
    return await createFreshRegistration(false);
  }

  async function connect() {
    const cli = findWarpCli();
    if (!cli) {
      return {
        ok: false,
        error: "Служба Cloudflare WARP не установлена в системе. Нажмите «Установить в 1 клик» для автоматической установки.",
      };
    }

    const initialStatus = await readCliStatus();
    if (initialStatus.registrationMissing) {
      const reg = await createFreshRegistration(false);
      if (!reg.ok) {
        return { ok: false, error: reg.error || "Не удалось зарегистрировать клиент WARP." };
      }
    }

    let res = await execWarpCli(["connect"]);
    if (!res.ok && hasRegistrationMissingText(`${res.error || ""} ${res.stdout || ""}`)) {
      const reg = await ensureRegistration();
      if (reg.ok) {
        res = await execWarpCli(["connect"]);
      }
    }

    if (!res.ok) {
      return { ok: false, error: res.error || "Не удалось запустить подключение WARP." };
    }

    // `warp-cli connect` асинхронен — ждём до ~2.5 с перехода из Disconnected в Connected/Connecting/Unable
    let latest = await readCliStatus();
    let retriedReg = false;
    for (let attempt = 0; attempt < 5; attempt += 1) {
      if (latest.connected) break;
      if (latest.registrationMissing && !retriedReg) {
        retriedReg = true;
        const reg = await createFreshRegistration(false);
        if (reg.ok) {
          await execWarpCli(["connect"]);
        }
      } else if (latest.unable) {
        break;
      }
      await new Promise((r) => setTimeout(r, 500));
      latest = await readCliStatus();
    }

    const fullStatus = await getStatus({ skipTrace: true, notify: true });

    if (fullStatus.unable) {
      return {
        ok: false,
        error: fullStatus.reason
          ? `Не удалось подключиться (${fullStatus.reason}). Попробуйте сменить протокол на WireGuard или перерегистрировать клиент.`
          : "Служба WARP сообщила об ошибке подключения (Unable).",
      };
    }

    return { ok: true, status: fullStatus };
  }

  async function disconnect() {
    const cli = findWarpCli();
    if (!cli) {
      cachedConnected = false;
      return { ok: true };
    }

    const res = await execWarpCli(["disconnect"]);
    if (!res.ok) {
      return { ok: false, error: res.error || "Не удалось отключить WARP." };
    }

    for (let attempt = 0; attempt < 5; attempt += 1) {
      const st = await readCliStatus();
      if (!st.connected && !st.connecting) break;
      await new Promise((r) => setTimeout(r, 300));
    }

    await getStatus({ skipTrace: true, notify: true });
    return { ok: true };
  }

  async function toggle() {
    const st = await readCliStatus();
    if (st.connected || st.connecting) {
      return await disconnect();
    }
    return await connect();
  }

  async function applyCliMode(cliMode) {
    let res = await execWarpCli(["mode", cliMode]);
    if (!res.ok) {
      res = await execWarpCli(["set-mode", cliMode]);
    }
    return res;
  }

  async function setMode(mode) {
    const allowed = new Set(VALID_WARP_MODES);
    if (!allowed.has(mode)) {
      return { ok: false, error: `Неизвестный режим WARP: ${mode}` };
    }

    const cli = findWarpCli();
    if (!cli) {
      cachedMode = mode;
      saveSettings({ ...loadSettings(), warpMode: mode });
      return { ok: true };
    }

    let res;
    if (mode === "split") {
      res = await applyCliMode("warp");
    } else {
      // Для всех 7 официальных режимов сбрасываем правила раздельного туннеля, чтобы исключения не мешали
      await execWarpCli(["tunnel", "host", "reset"]);
      await execWarpCli(["tunnel", "ip", "reset"]);
      res = await applyCliMode(mode);
    }

    if (!res.ok) {
      return { ok: false, error: res.error || `Не удалось переключить режим WARP на ${mode}.` };
    }

    cachedMode = mode;
    saveSettings({ ...loadSettings(), warpMode: mode });
    await getStatus({ skipTrace: true, notify: true });
    return { ok: true };
  }

  async function setEndpoint(endpoint) {
    const cmd = buildEndpointCommand(endpoint);
    if (!cmd) {
      return {
        ok: false,
        error: "Некорректный формат узла: укажите IP:ПОРТ (например, 162.159.193.10:2408) или «auto».",
      };
    }

    const cli = findWarpCli();
    if (!cli) {
      return { ok: false, error: "Служба Cloudflare WARP не установлена." };
    }

    const res = await execWarpCli(cmd);
    if (!res.ok) {
      return { ok: false, error: res.error || "Не удалось обновить узел подключения WARP." };
    }

    await getStatus({ skipTrace: true, notify: true });
    return { ok: true };
  }

  async function setSplitTunnel(options = {}) {
    const cli = findWarpCli();
    if (!cli) {
      return { ok: false, error: "Служба Cloudflare WARP не установлена." };
    }

    const { enabled, domains = [] } = options;
    if (!enabled) {
      const r1 = await execWarpCli(["tunnel", "host", "reset"]);
      const r2 = await execWarpCli(["tunnel", "ip", "reset"]);
      if (!r1.ok && !r2.ok) {
        return { ok: false, error: r1.error || r2.error || "Не удалось сбросить правила раздельного туннеля." };
      }
      await getStatus({ skipTrace: true, notify: true });
      return { ok: true, applied: [], rejected: [] };
    }

    const built = buildSplitTunnelCommands(domains);
    if (domains.length > 0 && built.commands.length === 0 && built.rejected.length > 0) {
      return {
        ok: false,
        error: built.rejected[0].reason,
        applied: [],
        rejected: built.rejected,
      };
    }

    await execWarpCli(["tunnel", "host", "reset"]);
    await execWarpCli(["tunnel", "ip", "reset"]);

    const applied = [];
    const failed = [];
    for (const cmd of built.commands) {
      const value = cmd[cmd.length - 1];
      const res = await execWarpCli(cmd);
      if (res.ok) applied.push(value);
      else failed.push({ value, error: res.error || "Ошибка команды warp-cli" });
    }

    if (built.commands.length > 0 && applied.length === 0) {
      return {
        ok: false,
        error: failed[0]?.error || "Не удалось применить правила раздельного туннеля.",
        applied,
        rejected: built.rejected,
        failed,
      };
    }

    await getStatus({ skipTrace: true, notify: true });
    return {
      ok: true,
      applied,
      rejected: built.rejected,
      failed,
    };
  }

  async function setProtocol(protocol) {
    const normalized =
      String(protocol || "").trim().toLowerCase() === "wireguard"
        ? "WireGuard"
        : String(protocol || "").trim().toLowerCase() === "masque"
          ? "MASQUE"
          : null;

    if (!normalized) {
      return { ok: false, error: "Поддерживаются только протоколы MASQUE и WireGuard." };
    }

    const cli = findWarpCli();
    if (!cli) {
      return { ok: false, error: "Служба Cloudflare WARP не установлена." };
    }

    const res = await execWarpCli(["tunnel", "protocol", "set", normalized]);
    if (!res.ok) {
      return { ok: false, error: res.error || `Не удалось переключить протокол на ${normalized}.` };
    }

    await getStatus({ skipTrace: true, notify: true });
    return { ok: true };
  }

  async function register() {
    const cli = findWarpCli();
    if (!cli) {
      return { ok: false, error: "Служба Cloudflare WARP не установлена." };
    }
    const res = await createFreshRegistration(true);
    if (!res.ok) {
      return { ok: false, error: res.error || "Не удалось зарегистрировать клиент WARP." };
    }
    await getStatus({ skipTrace: true, notify: true });
    return { ok: true };
  }

  function downloadFile(url, destPath, onProgress) {
    return new Promise((resolve, reject) => {
      const https = require("https");
      const http = require("http");
      const get = (targetUrl, redirects = 0) => {
        if (redirects > 5) return reject(new Error("Слишком много перенаправлений при скачивании"));
        const protocol = targetUrl.startsWith("https") ? https : http;
        protocol
          .get(targetUrl, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
              return get(res.headers.location, redirects + 1);
            }
            if (res.statusCode !== 200) {
              return reject(new Error(`Ошибка скачивания: HTTP ${res.statusCode}`));
            }
            const total = parseInt(res.headers["content-length"] || "60000000", 10);
            let downloaded = 0;
            const fileStream = fs.createWriteStream(destPath);
            res.on("data", (chunk) => {
              downloaded += chunk.length;
              onProgress(downloaded, total);
            });
            res.pipe(fileStream);
            fileStream.on("finish", () => {
              fileStream.close(() => resolve());
            });
            fileStream.on("error", (err) => {
              try {
                fs.unlink(destPath, () => undefined);
              } catch (_) {}
              reject(err);
            });
          })
          .on("error", reject);
      };
      get(url);
    });
  }

  async function install(onProgress = () => undefined) {
    if (!app) {
      return { ok: false, error: "Установка недоступна вне Electron-приложения." };
    }

    const msiUrl = "https://1111-releases.cloudflareclient.com/windows/Cloudflare_WARP_Release-x64.msi";
    const tempMsi = path.join(app.getPath("temp"), "Cloudflare_WARP_Release-x64.msi");
    const system32 = path.join(process.env.SystemRoot || "C:\\Windows", "System32");
    const powershell = path.join(system32, "WindowsPowerShell", "v1.0", "powershell.exe");

    try {
      onProgress({ stage: "download", percent: 5, label: "Скачивание Cloudflare WARP..." });
      await downloadFile(msiUrl, tempMsi, (downloaded, total) => {
        const pct = 5 + Math.round((downloaded / total) * 65);
        onProgress({
          stage: "download",
          percent: Math.min(70, pct),
          label: `Скачивание: ${Math.round(downloaded / 1024 / 1024)} из ${Math.round(total / 1024 / 1024)} МБ`,
        });
      });

      onProgress({ stage: "install", percent: 75, label: "Тихая установка службы WARP..." });

      const script = [
        "$ErrorActionPreference = 'Stop'",
        `$arg = '/i "${tempMsi.replace(/'/g, "''")}" /qn /norestart'`,
        "$proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $arg -Verb RunAs -Wait -PassThru",
        "if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) { throw \"msiexec завершился с кодом $($proc.ExitCode)\" }",
      ].join("; ");

      const psRes = await new Promise((resolve) => {
        execFile(
          powershell,
          ["-NoProfile", "-NonInteractive", "-Command", script],
          { windowsHide: true },
          (err, _stdout, stderr) => {
            if (err) {
              resolve({ ok: false, error: (stderr || err.message || "Ошибка установки MSI").toString().trim() });
            } else {
              resolve({ ok: true });
            }
          },
        );
      });

      if (!psRes.ok) {
        return {
          ok: false,
          error: `Не удалось установить Cloudflare WARP: ${psRes.error}`,
        };
      }

      onProgress({ stage: "configure", percent: 90, label: "Регистрация и запуск службы..." });

      for (let attempt = 0; attempt < 25; attempt += 1) {
        if (findWarpCli()) break;
        await new Promise((r) => setTimeout(r, 1000));
      }

      if (!findWarpCli()) {
        return {
          ok: false,
          error: "Установка завершена, но служба WARP ещё инициализируется. Попробуйте обновить статус через несколько секунд.",
        };
      }

      const regRes = await createFreshRegistration(false);
      if (!regRes.ok) {
        return {
          ok: false,
          error: `Клиент установлен, но регистрация не удалась: ${regRes.error}`,
        };
      }

      const savedMode = (loadSettings() && loadSettings().warpMode) || "proxy";
      const cliTargetMode = savedMode === "split" ? "warp" : savedMode;
      const modeRes = await applyCliMode(cliTargetMode);
      if (!modeRes.ok) {
        return {
          ok: false,
          error: `Клиент зарегистрирован, но не удалось задать режим ${cliTargetMode}: ${modeRes.error}`,
        };
      }

      const connRes = await connect();
      if (!connRes.ok) {
        return {
          ok: false,
          error: connRes.error || "Клиент установлен, но не удалось подключиться к WARP.",
        };
      }

      onProgress({ stage: "done", percent: 100, label: "Готово! Cloudflare WARP установлен и подключён." });
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : String(err) };
    }
  }

  async function openDownload() {
    if (shell) {
      await shell.openExternal("https://1.1.1.1/");
    }
    return { ok: true };
  }

  return {
    findWarpCli,
    execWarpCli,
    checkLocalPort,
    getStatus,
    connect,
    disconnect,
    toggle,
    setMode,
    setEndpoint,
    setSplitTunnel,
    setProtocol,
    register,
    install,
    openDownload,
    getCachedState: () => ({ connected: cachedConnected, mode: cachedMode }),
  };
}

module.exports = {
  DEFAULT_PROXY_PORT,
  VALID_WARP_MODES,
  normalizeWarpMode,
  parseWarpStatusOutput,
  parseWarpSettingsOutput,
  isIpOrCidr,
  isIpRange,
  isExeName,
  buildSplitTunnelCommands,
  buildEndpointCommand,
  parseTraceText,
  createWarpController,
};
