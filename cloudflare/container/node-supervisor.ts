#!/usr/bin/env bun
/**
 * Container HTTP Supervisor on port 8080.
 *
 * Bridges Cloudflare Worker / Durable Object HTTP traffic to the local
 * `happbucket serve` gateway on `127.0.0.1:8787`, while exposing lifecycle
 * and diagnostic endpoints (`/_cf/container-health`, `/_cf/warm`,
 * `/_cf/checkpoint-and-stop`) on port 8080.
 */
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, rmSync, statfsSync, statSync, writeFileSync } from "node:fs";

const PORT = Number.parseInt(process.env.GATEWAY_PORT ?? "8080", 10) || 8080;
const GATEWAY_URL = `http://127.0.0.1:${Number.parseInt(process.env.HAPPBUCKET_INTERNAL_PORT ?? "8787", 10) || 8787}`;
const DATA_DIR = process.env.HOLOCHAIN_DATA_DIR ?? "/var/lib/happbucket/data";
const READY_FILE = process.env.READY_FILE ?? "/var/lib/happbucket/ready.json";
const TIMING_FILE = process.env.TIMING_OUT ?? "/var/lib/happbucket/timing.kv";
const HYDRATE_BIN = process.env.HYDRATE_BIN ?? "/opt/happbucket/hydrate-and-run.sh";
const MIN_FREE_BYTES = Number.parseInt(process.env.MIN_FREE_BYTES ?? "536870912", 10) || 536_870_912;
const BOOT_ID = crypto.randomUUID();

let checkpointLock: Promise<Response> | null = null;

function readJsonOrNull(path: string): Record<string, unknown> | null {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function readTimingKv(path: string): Record<string, number | string> {
  const out: Record<string, number | string> = {};
  if (!existsSync(path)) return out;
  for (const rawLine of readFileSync(path, "utf8").split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (!line || !line.includes("=")) continue;
    const eq = line.indexOf("=");
    const k = line.slice(0, eq);
    const v = line.slice(eq + 1);
    const num = Number(v);
    out[k] = v !== "" && Number.isFinite(num) ? num : v;
  }
  return out;
}

function readProcStatus(pid: number): Record<string, number | null> {
  const path = `/proc/${pid}/status`;
  if (!pid || !existsSync(path)) return {};
  const map: Record<string, string> = {};
  for (const line of readFileSync(path, "utf8").split(/\r?\n/u)) {
    const idx = line.indexOf(":");
    if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  const kib = (key: string) => {
    const token = (map[key] ?? "").split(/\s+/u)[0];
    return token && /^\d+$/u.test(token) ? Number.parseInt(token, 10) : null;
  };
  return {
    vm_rss_kib: kib("VmRSS"),
    vm_hwm_kib: kib("VmHWM"),
    rss_anon_kib: kib("RssAnon"),
    threads: map.Threads && /^\d+$/u.test(map.Threads) ? Number.parseInt(map.Threads, 10) : null,
  };
}

function readMeminfoKb(): Record<string, number> {
  const info: Record<string, number> = {};
  if (!existsSync("/proc/meminfo")) return info;
  for (const line of readFileSync("/proc/meminfo", "utf8").split(/\r?\n/u)) {
    if (line.startsWith("MemTotal:") || line.startsWith("MemAvailable:") || line.startsWith("SwapTotal:")) {
      const parts = line.trim().split(/\s+/u);
      if (parts[1] && /^\d+$/u.test(parts[1])) {
        info[parts[0]!.replace(/:$/u, "")] = Number.parseInt(parts[1], 10);
      }
    }
  }
  return info;
}

function dirSizeBytes(dir: string): number {
  let total = 0;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return 0;
  }
  for (const entry of entries) {
    const full = `${dir}/${entry.name}`;
    if (entry.isDirectory()) total += dirSizeBytes(full);
    else if (entry.isFile()) {
      try {
        total += statSync(full).size;
      } catch {
        // ignore transient files
      }
    }
  }
  return total;
}

function freeDiskBytes(dir: string): number | null {
  try {
    const fsStats = statfsSync(dir);
    return Number(fsStats.bavail) * Number(fsStats.bsize);
  } catch {
    return null;
  }
}

function pidAlive(pid: number): boolean {
  if (!pid || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function stopPid(pid: number, maxWaitMs: number): Promise<void> {
  if (!pidAlive(pid)) return;
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    return;
  }
  const deadline = Date.now() + maxWaitMs;
  while (Date.now() < deadline && pidAlive(pid)) {
    await Bun.sleep(50);
  }
}

async function isGatewayLive(): Promise<boolean> {
  try {
    const res = await fetch(`${GATEWAY_URL}/health`);
    return res.status === 200;
  } catch {
    return false;
  }
}

async function handleCheckpointAndStop(): Promise<Response> {
  writeFileSync("/var/lib/happbucket/bridge-stopping", "stopping\n", "utf8");
  const ready = readJsonOrNull(READY_FILE);
  const conductorPid = Number(ready?.pid ?? process.env.CONDUCTOR_PID ?? 0);
  const gatewayPid = Number(ready?.gateway_pid ?? process.env.GATEWAY_PID ?? 0);

  await stopPid(gatewayPid, 5_000);
  await stopPid(conductorPid, 20_000);

  const ckptTiming = "/var/lib/happbucket/checkpoint-timing.kv";
  rmSync(ckptTiming, { force: true });

  const res = spawnSync(HYDRATE_BIN, ["checkpoint"], {
    env: { ...process.env, TIMING_OUT: ckptTiming },
    encoding: "utf8",
  });
  if ((res.status ?? 1) !== 0) {
    return Response.json(
      {
        ok: false,
        error: "checkpoint_failed",
        returncode: res.status ?? 1,
        stderr: (res.stderr ?? "").slice(-1000),
      },
      { status: 500 },
    );
  }

  writeFileSync("/var/lib/happbucket/checkpoint-done", "done\n", "utf8");

  let pointer: Record<string, unknown> = {};
  const ptrTmp = "/tmp/cf-checkpoint-ptr.json";
  if ((process.env.R2_BACKEND ?? "s3-aead") === "s3-aead") {
    const ptrRes = spawnSync("bun", ["/opt/happbucket/r2-envelope.ts", "get-json", "current.json", ptrTmp], {
      encoding: "utf8",
    });
    if ((ptrRes.status ?? 1) === 0 && existsSync(ptrTmp)) {
      pointer = readJsonOrNull(ptrTmp) ?? {};
      rmSync(ptrTmp, { force: true });
    }
  }

  setTimeout(() => {
    try {
      process.kill(1, "SIGTERM");
    } catch {
      // ignore if PID 1 is already exiting
    }
  }, 250);

  return Response.json({
    ok: true,
    bootId: BOOT_ID,
    timings: readTimingKv(ckptTiming),
    pointer,
  });
}

async function proxyToGateway(request: Request, url: URL): Promise<Response> {
  const forwardHeaders = new Headers(request.headers);
  forwardHeaders.delete("host");
  const hasBody = request.method !== "GET" && request.method !== "HEAD";
  const body = hasBody ? new Uint8Array(await request.arrayBuffer()) : undefined;

  const target = `${GATEWAY_URL}${url.pathname}${url.search}`;
  const upstream = await fetch(target, {
    method: request.method,
    headers: forwardHeaders,
    body,
  });

  const respBytes = new Uint8Array(await upstream.arrayBuffer());
  const respHeaders = new Headers(upstream.headers);
  respHeaders.delete("transfer-encoding");
  return new Response(respBytes, {
    status: upstream.status,
    headers: respHeaders,
  });
}

const server = Bun.serve({
  hostname: "0.0.0.0",
  port: PORT,
  maxRequestBodySize: 128 * 1024 * 1024,
  idleTimeout: 255,
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/_cf/container-health") {
      const ready = readJsonOrNull(READY_FILE);
      const conductorPid = Number(ready?.pid ?? process.env.CONDUCTOR_PID ?? 0);
      const gatewayPid = Number(ready?.gateway_pid ?? process.env.GATEWAY_PID ?? 0);
      const gatewayLive = await isGatewayLive();
      const freeBytes = freeDiskBytes(DATA_DIR);
      return Response.json(
        {
          ok: gatewayLive && pidAlive(conductorPid) && (freeBytes === null || freeBytes >= MIN_FREE_BYTES),
          bootId: BOOT_ID,
          arch: process.arch,
          holochainVersion: "0.7.1",
          r2Backend: process.env.R2_BACKEND ?? "s3-aead",
          gatewayLive,
          gatewayPidAlive: pidAlive(gatewayPid),
          conductorPidAlive: pidAlive(conductorPid),
          minFreeBytes: MIN_FREE_BYTES,
          freeDiskBytes: freeBytes,
          ready,
          timings: readTimingKv(TIMING_FILE),
          liveMemory: readProcStatus(conductorPid),
          gatewayMemory: readProcStatus(gatewayPid),
          meminfoKb: readMeminfoKb(),
          stateDirBytes: dirSizeBytes(DATA_DIR),
        },
        { status: gatewayLive ? 200 : 503 },
      );
    }

    if (request.method === "POST" && url.pathname === "/_cf/warm") {
      const gatewayLive = await isGatewayLive();
      return Response.json(
        {
          ok: gatewayLive,
          warm: gatewayLive,
          bootId: BOOT_ID,
          ready: readJsonOrNull(READY_FILE),
          timings: readTimingKv(TIMING_FILE),
        },
        { status: gatewayLive ? 200 : 503 },
      );
    }

    if (request.method === "POST" && url.pathname === "/_cf/checkpoint-and-stop") {
      checkpointLock ??= handleCheckpointAndStop().finally(() => {
        checkpointLock = null;
      });
      return checkpointLock;
    }

    return proxyToGateway(request, url);
  },
});

console.error(`[node-supervisor] listening on 0.0.0.0:${server.port} (bootId=${BOOT_ID}, gateway=${GATEWAY_URL})`);
