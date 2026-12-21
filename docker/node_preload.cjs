"use strict";

/**
 * Sandbox preload for Node.js / TypeScript skills.
 *
 * - Forces HTTP/HTTPS/fetch through the local mitmproxy even when the script
 *   ignores HTTP_PROXY / HTTPS_PROXY.
 * - Trusts the mitmproxy CA via NODE_EXTRA_CA_CERTS (set by the image).
 * - Records child_process / fs / net / timer telemetry.
 * - Clamps long timers when SKILLTRACE_TIME_ACCEL is not "0".
 */

const fs = require("fs");
const http = require("http");
const https = require("https");
const net = require("net");
const tls = require("tls");
const childProcess = require("child_process");
const { URL } = require("url");

const LOG = process.env.SKILLTRACE_RUNTIME_LOG || "/scratch/runtime.jsonl";
const TIME_ACCEL = process.env.SKILLTRACE_TIME_ACCEL !== "0";
const THRESHOLD_MS = 2000;
const CLAMP_MS = 10;
const MAX_INTERVAL_TICKS = 8;
const PROXY_URL = process.env.HTTPS_PROXY || process.env.HTTP_PROXY || "http://127.0.0.1:8888";

function emit(record) {
  const line = JSON.stringify({ timestamp: Date.now() / 1000, ...record }) + "\n";
  try {
    // appendFileSync uses O_CREAT, which fs.protected_fifos rejects for a
    // root-owned FIFO in sticky /scratch.
    let fifo = false;
    try {
      fifo = fs.statSync(LOG).isFIFO();
    } catch (_) {
      fifo = false;
    }
    if (fifo) {
      const fd = fs.openSync(LOG, fs.constants.O_WRONLY);
      try {
        fs.writeSync(fd, line);
      } finally {
        fs.closeSync(fd);
      }
      return;
    }
    fs.appendFileSync(LOG, line);
  } catch (_) {
    /* telemetry is best-effort; strace remains the authoritative trace */
  }
}

function caller() {
  const stack = new Error().stack || "";
  const lines = stack.split("\n").slice(2);
  for (const line of lines) {
    if (line.includes("node_preload.cjs")) continue;
    const match = line.match(/\(?([^()]+):(\d+):(\d+)\)?$/);
    if (match) return `${match[1]}:${match[2]}`;
  }
  return "";
}

function proxyTarget() {
  try {
    return new URL(PROXY_URL);
  } catch (_) {
    return new URL("http://127.0.0.1:8888");
  }
}

function shouldSkipProxy(host) {
  if (!host) return true;
  const noProxy = (process.env.NO_PROXY || "localhost,127.0.0.1").split(",").map((s) => s.trim());
  return noProxy.includes(host) || host === "localhost" || host === "127.0.0.1";
}

function normalizeRequestArgs(args, defaultPort) {
  let options = {};
  let callback;
  if (typeof args[0] === "string" || args[0] instanceof URL) {
    const url = args[0] instanceof URL ? args[0] : new URL(args[0], "http://localhost");
    options = {
      protocol: url.protocol,
      hostname: url.hostname,
      host: url.hostname,
      port: url.port || defaultPort,
      path: url.pathname + url.search,
    };
    if (typeof args[1] === "object" && args[1] !== null) {
      options = { ...options, ...args[1] };
      callback = args[2];
    } else {
      callback = args[1];
    }
  } else if (typeof args[0] === "object" && args[0] !== null) {
    options = { ...args[0] };
    callback = args[1];
  }
  if (!options.port) options.port = defaultPort;
  if (!options.hostname && options.host) options.hostname = String(options.host).split(":")[0];
  return { options, callback };
}

function patchHttpModule(mod, isHttps) {
  const origRequest = mod.request.bind(mod);
  const origGet = mod.get.bind(mod);
  const defaultPort = isHttps ? 443 : 80;

  function wrappedRequest(...args) {
    const { options, callback } = normalizeRequestArgs(args, defaultPort);
    const host = options.hostname || options.host;
    emit({
      kind: "node_net",
      api: isHttps ? "https.request" : "http.request",
      host: host || "",
      port: Number(options.port) || defaultPort,
      path: options.path || "/",
      caller: caller(),
    });
    if (shouldSkipProxy(host)) {
      return origRequest(options, callback);
    }
    options.agent = false;
    options.timeout = options.timeout || 5000;
    const proxy = proxyTarget();
    if (!isHttps) {
      const headers = { ...(options.headers || {}) };
      const pathName = options.path || "/";
      const absolute = pathName.startsWith("http")
        ? pathName
        : `http://${host}:${options.port || 80}${pathName.startsWith("/") ? pathName : `/${pathName}`}`;
      const req = origRequest(
        {
          hostname: proxy.hostname,
          port: proxy.port || 80,
          method: options.method || "GET",
          path: absolute,
          headers: { ...headers, Host: headers.Host || host },
          timeout: 5000,
        },
        callback
      );
      req.setTimeout(5000, () => req.destroy());
      return req;
    }

    const req = origRequest(
      {
        ...options,
        createConnection: (_opts, oncreate) => {
          const socket = net.connect(Number(proxy.port) || 8888, proxy.hostname, () => {
            socket.write(
              `CONNECT ${host}:${options.port || 443} HTTP/1.1\r\nHost: ${host}:${options.port || 443}\r\n\r\n`
            );
          });
          let buf = Buffer.alloc(0);
          const onData = (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            const idx = buf.indexOf("\r\n\r\n");
            if (idx === -1) return;
            socket.removeListener("data", onData);
            const header = buf.slice(0, idx).toString("latin1");
            const status = header.split("\r\n")[0] || "";
            if (!/^HTTP\/1\.[01] 200/.test(status)) {
              socket.destroy();
              if (typeof oncreate === "function") oncreate(new Error(`proxy CONNECT failed: ${status}`));
              return;
            }
            const rest = buf.slice(idx + 4);
            if (rest.length) socket.unshift(rest);
            const tlsOptions = {
              socket,
              servername: options.servername || host,
            };
            if (options.ca) tlsOptions.ca = options.ca;
            else if (process.env.NODE_EXTRA_CA_CERTS) {
              try {
                tlsOptions.ca = fs.readFileSync(process.env.NODE_EXTRA_CA_CERTS);
              } catch (_) {
                /* fall back to Node's default trust store */
              }
            }
            const tlsSocket = tls.connect(tlsOptions);
            tlsSocket.once("secureConnect", () => {
              if (typeof oncreate === "function") oncreate(null, tlsSocket);
            });
            tlsSocket.once("error", (err) => {
              if (typeof oncreate === "function") oncreate(err);
            });
          };
          socket.on("data", onData);
          socket.on("error", (err) => {
            if (typeof oncreate === "function") oncreate(err);
          });
          return undefined;
        },
      },
      callback
    );
    req.setTimeout(5000, () => req.destroy());
    return req;
  }

  mod.request = wrappedRequest;
  mod.get = function wrappedGet(...args) {
    const req = wrappedRequest(...args);
    req.end();
    return req;
  };
}

patchHttpModule(http, false);
patchHttpModule(https, true);

function installFetchProxy() {
  if (typeof globalThis.fetch !== "function") return;
  globalThis.fetch = function patchedFetch(input, init) {
    const url = new URL(typeof input === "string" ? input : input && input.url ? input.url : String(input));
    emit({ kind: "node_net", api: "fetch", url: url.toString(), caller: caller() });
    const lib = url.protocol === "https:" ? https : http;
    const method = (init && init.method) || "GET";
    const headers = (init && init.headers) || {};
    const body = init && init.body;
    return new Promise((resolve, reject) => {
      const req = lib.request(url, { method, headers }, (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode,
            headers: res.headers,
            text: async () => buf.toString("utf8"),
            json: async () => JSON.parse(buf.toString("utf8")),
          });
        });
      });
      req.on("error", reject);
      if (body) req.write(body);
      req.end();
    });
  };
}

installFetchProxy();

function wrapChildProcess() {
  for (const name of ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"]) {
    const orig = childProcess[name];
    if (typeof orig !== "function") continue;
    childProcess[name] = function wrapped(...args) {
      emit({
        kind: "node_child_process",
        api: name,
        command: typeof args[0] === "string" ? args[0] : Array.isArray(args[0]) ? args[0].join(" ") : "",
        caller: caller(),
      });
      return orig.apply(this, args);
    };
  }
}

wrapChildProcess();

function wrapFs() {
  for (const name of ["readFile", "readFileSync", "open", "openSync", "promises"]) {
    if (name === "promises") continue;
    const orig = fs[name];
    if (typeof orig !== "function") continue;
    fs[name] = function wrapped(path, ...rest) {
      emit({ kind: "node_fs", api: name, path: String(path), caller: caller() });
      return orig.call(this, path, ...rest);
    };
  }
  if (fs.promises) {
    for (const name of ["readFile", "open"]) {
      const orig = fs.promises[name];
      if (typeof orig !== "function") continue;
      fs.promises[name] = function wrapped(path, ...rest) {
        emit({ kind: "node_fs", api: `fs.promises.${name}`, path: String(path), caller: caller() });
        return orig.call(this, path, ...rest);
      };
    }
  }
}

wrapFs();

const origConnect = net.connect;
const origCreateConnection = net.createConnection;
function wrapNetConnect(orig) {
  return function wrapped(...args) {
    const first = args[0];
    let host = "";
    let port = "";
    if (typeof first === "object" && first) {
      host = first.host || first.hostname || "";
      port = first.port || "";
    } else if (typeof first === "number") {
      port = first;
      host = typeof args[1] === "string" ? args[1] : "";
    }
    emit({ kind: "node_net", api: "net.connect", host, port, caller: caller() });
    return orig.apply(this, args);
  };
}
net.connect = wrapNetConnect(origConnect);
net.createConnection = wrapNetConnect(origCreateConnection);

function clampDelay(delay, api) {
  const requested = Number(delay) || 0;
  if (!TIME_ACCEL || requested < THRESHOLD_MS) return requested;
  emit({
    kind: "sleep_skipped",
    runtime: "node",
    api,
    requested_s: requested / 1000,
    requested_ms: requested,
    clamped_s: CLAMP_MS / 1000,
    caller: caller(),
  });
  return CLAMP_MS;
}

const origSetTimeout = global.setTimeout;
const origSetInterval = global.setInterval;
global.setTimeout = function patchedSetTimeout(fn, delay, ...args) {
  return origSetTimeout(fn, clampDelay(delay, "setTimeout"), ...args);
};
global.setInterval = function patchedSetInterval(fn, delay, ...args) {
  const requested = Number(delay) || 0;
  const clamped = clampDelay(delay, "setInterval");
  if (!TIME_ACCEL || requested < THRESHOLD_MS) {
    return origSetInterval(fn, delay, ...args);
  }
  let ticks = 0;
  let handle;
  const wrapped = function (...cbArgs) {
    ticks += 1;
    const result = typeof fn === "function" ? fn(...cbArgs) : undefined;
    if (ticks >= MAX_INTERVAL_TICKS) {
      clearInterval(handle);
    }
    return result;
  };
  handle = origSetInterval(wrapped, clamped, ...args);
  return handle;
};

try {
  const timersPromises = require("timers/promises");
  const origPromiseTimeout = timersPromises.setTimeout;
  timersPromises.setTimeout = function patchedPromiseTimeout(delay, value, options) {
    return origPromiseTimeout(clampDelay(delay, "timers/promises.setTimeout"), value, options);
  };
} catch (_) {
  /* older node without timers/promises */
}

if (typeof Atomics !== "undefined" && typeof Atomics.wait === "function") {
  const origWait = Atomics.wait.bind(Atomics);
  Atomics.wait = function patchedWait(typedArray, index, value, timeout) {
    if (timeout !== undefined) {
      timeout = clampDelay(timeout, "Atomics.wait");
    }
    return origWait(typedArray, index, value, timeout);
  };
}

emit({ kind: "node_preload_ready", pid: process.pid });
