#!/usr/bin/env bun
/**
 * Repeatable M3 third-party S3 conformance check using official `rclone/rclone`
 * and `restic/restic` Docker containers against a live `happbucket serve` process
 * backed by a real Holochain 0.7.1 conductor.
 */
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const REPO_ROOT = resolve(import.meta.dir, "..");
const HAPP_PATH = join(REPO_ROOT, "dist", "happbucket", "happbucket.happ");
const DOCKER_IMAGE = process.env.HOLOCHAIN_DOCKER_IMAGE ?? "cf-node-holochain071:arm64";
const RCLONE_IMAGE = process.env.RCLONE_DOCKER_IMAGE ?? "rclone/rclone:latest";
const RESTIC_IMAGE = process.env.RESTIC_DOCKER_IMAGE ?? "restic/restic:latest";
const HOLOCHAIN_BIN = process.env.HOLOCHAIN_BIN;
const ORIGIN = "happbucket-gateway";

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) {
    throw new Error(`Assertion failed: ${msg}`);
  }
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

async function allocateFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to allocate port")));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) reject(err);
        else resolvePort(port);
      });
    });
  });
}

async function waitForTcp(host: string, port: number, timeoutMs = 45_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const ok = await new Promise<boolean>((res) => {
      const sock = connect({ host, port });
      sock.once("connect", () => {
        sock.destroy();
        res(true);
      });
      sock.once("error", () => {
        sock.destroy();
        res(false);
      });
    });
    if (ok) return;
    await Bun.sleep(100);
  }
  throw new Error(`Timed out waiting for TCP ${host}:${port}`);
}

async function waitForHealth(
  port: number,
  proc: Bun.Subprocess,
  timeoutMs = 45_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      const out = proc.stdout && typeof proc.stdout !== "number" ? await new Response(proc.stdout).text().catch(() => "") : "";
      const err = proc.stderr && typeof proc.stderr !== "number" ? await new Response(proc.stderr).text().catch(() => "") : "";
      throw new Error(`happbucket serve exited early with code ${proc.exitCode}\nSTDOUT:\n${out}\nSTDERR:\n${err}`);
    }
    try {
      const res = await fetch(`http://127.0.0.1:${port}/health`);
      if (res.ok) {
        const json = (await res.json()) as { ok?: boolean; manifestStore?: string };
        if (json.ok && json.manifestStore === "holochain") return;
      }
    } catch {
      // Retry until ready
    }
    await Bun.sleep(150);
  }
  throw new Error(`Timed out waiting for happbucket serve /health on port ${port}`);
}

interface ConductorHandle {
  adminUrl: string;
  happPathInContext: string;
  stop(): Promise<void>;
}

async function startDockerConductor(opts: {
  name: string;
  conductorDir: string;
  adminPort: number;
  appPort: number;
  passphrase: string;
}): Promise<ConductorHandle> {
  const configPath = join(opts.conductorDir, "conductor.yaml");
  const containerDataDir = "/conductor/data";
  const yaml = [
    `data_root_path: ${containerDataDir}`,
    "keystore:",
    "  type: lair_server_in_proc",
    "admin_interfaces:",
    "  - driver:",
    "      type: websocket",
    `      port: ${opts.adminPort}`,
    `      allowed_origins: ${ORIGIN}`,
    "      danger_bind_addr: 0.0.0.0",
    "",
  ].join("\n");
  mkdirSync(join(opts.conductorDir, "data"), { recursive: true });
  writeFileSync(configPath, yaml, { mode: 0o600 });

  const relayScript = [
    "import asyncio, subprocess",
    `app_port = ${opts.appPort}`,
    "ip = subprocess.check_output(['hostname', '-i'], text=True).strip().split()[0]",
    "async def pipe(r, w):",
    "  try:",
    "    while True:",
    "      d = await r.read(65536)",
    "      if not d: break",
    "      w.write(d)",
    "      await w.drain()",
    "  except Exception: pass",
    "  finally: w.close()",
    "async def handle(cr, cw):",
    "  try:",
    "    sr, sw = await asyncio.open_connection('127.0.0.1', app_port)",
    "  except Exception:",
    "    cw.close(); return",
    "  await asyncio.gather(pipe(cr, sw), pipe(sr, cw))",
    "async def main():",
    "  srv = await asyncio.start_server(handle, ip, app_port)",
    "  async with srv: await srv.serve_forever()",
    "asyncio.run(main())",
  ].join("\n");
  writeFileSync(join(opts.conductorDir, "relay.py"), relayScript, { mode: 0o644 });

  const passFileHost = join(opts.conductorDir, "passphrase");
  writeFileSync(passFileHost, `${opts.passphrase}\n`, { mode: 0o600 });
  const logFileHost = join(opts.conductorDir, "conductor.log");
  writeFileSync(logFileHost, "", { mode: 0o644 });

  const platformArgs = process.arch === "arm64" ? ["--platform", "linux/arm64"] : [];
  const bootCmd = [
    "python3 /conductor/relay.py &",
    "RELAY_PID=$!",
    "trap 'kill -TERM $HC_PID $RELAY_PID 2>/dev/null || true; wait $HC_PID 2>/dev/null || true; exit 0' TERM INT",
    "holochain --piped -c /conductor/conductor.yaml < /conductor/passphrase >> /conductor/conductor.log 2>&1 &",
    "HC_PID=$!",
    "wait $HC_PID",
  ].join("\n");

  const runArgs = [
    "docker",
    "run",
    "-d",
    "--rm",
    "--name",
    opts.name,
    ...platformArgs,
    "--entrypoint",
    "sh",
    "-e",
    "MALLOC_ARENA_MAX=2",
    "-p",
    `127.0.0.1:${opts.adminPort}:${opts.adminPort}`,
    "-p",
    `127.0.0.1:${opts.appPort}:${opts.appPort}`,
    "-v",
    `${opts.conductorDir}:/conductor`,
    "-v",
    `${resolve(HAPP_PATH)}:/happ/happbucket.happ:ro`,
    DOCKER_IMAGE,
    "-c",
    bootCmd,
  ];

  const startRes = Bun.spawnSync(runArgs, { stdout: "pipe", stderr: "pipe" });
  if (startRes.exitCode !== 0) {
    throw new Error(`Failed to start Docker Holochain container: ${startRes.stderr.toString().trim()}`);
  }

  try {
    const deadline = Date.now() + 45_000;
    let ready = false;
    while (Date.now() < deadline) {
      const logText = await Bun.file(logFileHost).text().catch(() => "");
      if (logText.includes("Conductor ready.")) {
        ready = true;
        break;
      }
      const inspect = Bun.spawnSync(["docker", "inspect", "-f", "{{.State.Running}}", opts.name], {
        stdout: "pipe",
        stderr: "pipe",
      });
      if (inspect.exitCode !== 0 || inspect.stdout.toString().trim() !== "true") {
        throw new Error(`Holochain container ${opts.name} exited early:\n${logText.slice(-2000)}`);
      }
      await Bun.sleep(100);
    }
    if (!ready) {
      const logText = await Bun.file(logFileHost).text().catch(() => "");
      throw new Error(`Timed out waiting for Conductor ready.\n${logText.slice(-2000)}`);
    }
    await waitForTcp("127.0.0.1", opts.adminPort, 10_000);
  } catch (err) {
    Bun.spawnSync(["docker", "rm", "-f", opts.name], { stdout: "ignore", stderr: "ignore" });
    throw err;
  }

  return {
    adminUrl: `ws://127.0.0.1:${opts.adminPort}`,
    happPathInContext: "/happ/happbucket.happ",
    async stop() {
      Bun.spawnSync(["docker", "stop", "-t", "15", opts.name], { stdout: "ignore", stderr: "ignore" });
      Bun.spawnSync(["docker", "rm", "-f", opts.name], { stdout: "ignore", stderr: "ignore" });
    },
  };
}

async function startHostConductor(opts: {
  bin: string;
  conductorDir: string;
  adminPort: number;
  passphrase: string;
}): Promise<ConductorHandle> {
  const dataDir = join(opts.conductorDir, "data");
  mkdirSync(dataDir, { recursive: true });
  const configPath = join(opts.conductorDir, "conductor.yaml");
  const yaml = [
    `data_root_path: ${dataDir}`,
    "keystore:",
    "  type: lair_server_in_proc",
    "admin_interfaces:",
    "  - driver:",
    "      type: websocket",
    `      port: ${opts.adminPort}`,
    `      allowed_origins: ${ORIGIN}`,
    "      danger_bind_addr: 127.0.0.1",
    "",
  ].join("\n");
  writeFileSync(configPath, yaml, { mode: 0o600 });

  const proc = Bun.spawn([opts.bin, "--piped", "-c", configPath], {
    stdin: new TextEncoder().encode(`${opts.passphrase}\n`),
    stdout: "pipe",
    stderr: "pipe",
    env: { ...process.env, MALLOC_ARENA_MAX: "2" },
  });

  try {
    await waitForTcp("127.0.0.1", opts.adminPort, 45_000);
  } catch (err) {
    proc.kill("SIGTERM");
    throw err;
  }

  return {
    adminUrl: `ws://127.0.0.1:${opts.adminPort}`,
    happPathInContext: HAPP_PATH,
    async stop() {
      proc.kill("SIGTERM");
      await proc.exited;
    },
  };
}

async function runDockerAsync(
  args: string[],
  label: string,
  timeoutMs = 60_000,
): Promise<{ stdout: string; stderr: string; elapsedMs: number }> {
  const t0 = performance.now();
  const proc = Bun.spawn(["docker", ...args], { stdout: "pipe", stderr: "pipe" });
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    proc.kill("SIGKILL");
  }, timeoutMs);

  const [exitCode, stdout, stderr] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  clearTimeout(timer);
  const elapsedMs = Math.round(performance.now() - t0);

  if (timedOut) {
    throw new Error(`${label} timed out after ${timeoutMs}ms`);
  }
  if (exitCode !== 0) {
    throw new Error(`${label} failed (exit ${exitCode}):\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`);
  }
  return { stdout, stderr, elapsedMs };
}

async function main(): Promise<void> {
  if (!existsSync(HAPP_PATH)) {
    throw new Error(`Missing ${HAPP_PATH}; run 'bun run build:zomes' first`);
  }

  const workDir = mkdtempSync(join(tmpdir(), "happbucket-m3-tools-"));
  const conductorDir = join(workDir, "conductor");
  const dataDir = join(workDir, "data");
  const srcDir = join(workDir, "src");
  const dstDir = join(workDir, "dst");
  const restoreDir = join(workDir, "restore");
  mkdirSync(conductorDir, { recursive: true });
  mkdirSync(dataDir, { recursive: true });
  mkdirSync(join(srcDir, "sub"), { recursive: true });
  mkdirSync(dstDir, { recursive: true });
  mkdirSync(restoreDir, { recursive: true });

  const helloPath = join(srcDir, "hello.txt");
  const nestedPath = join(srcDir, "sub", "nested.bin");
  const bigPath = join(srcDir, "big.bin");
  writeFileSync(helloPath, "hello from happbucket m3 conformance\n");
  writeFileSync(nestedPath, randomBytes(64 * 1024 + 17));
  writeFileSync(bigPath, randomBytes(6 * 1024 * 1024 + 123));

  const expectedHashes = {
    hello: sha256File(helloPath),
    nested: sha256File(nestedPath),
    big: sha256File(bigPath),
  };

  const passphrase = randomBytes(24).toString("hex");
  const masterKeyHex = randomBytes(32).toString("hex");
  const accessKeyId = `HBKM3${randomBytes(4).toString("hex").toUpperCase()}`;
  const secretAccessKey = randomBytes(24).toString("hex");

  let adminPort = await allocateFreePort();
  let appPort = await allocateFreePort();
  while (appPort === adminPort) appPort = await allocateFreePort();
  let s3Port = await allocateFreePort();
  while (s3Port === adminPort || s3Port === appPort) s3Port = await allocateFreePort();

  const containerName = `happbucket-m3-hc-${process.pid}-${randomBytes(3).toString("hex")}`;
  let conductor: ConductorHandle | null = null;
  let gatewayProc: Bun.Subprocess | null = null;
  const timingsMs: Record<string, number> = {};
  const tTotalStart = performance.now();

  try {
    const tConductor = performance.now();
    conductor = HOLOCHAIN_BIN
      ? await startHostConductor({ bin: HOLOCHAIN_BIN, conductorDir, adminPort, passphrase })
      : await startDockerConductor({
          name: containerName,
          conductorDir,
          adminPort,
          appPort,
          passphrase,
        });
    timingsMs.conductorBoot = Math.round(performance.now() - tConductor);

    const tGateway = performance.now();
    gatewayProc = Bun.spawn(
      [
        "bun",
        "run",
        "src/cli.ts",
        "serve",
        "--host",
        "0.0.0.0",
        "--port",
        String(s3Port),
        "--app-port",
        String(appPort),
        "--admin-url",
        conductor.adminUrl,
        "--happ",
        HAPP_PATH,
        "--data",
        dataDir,
      ],
      {
        cwd: REPO_ROOT,
        stdout: "pipe",
        stderr: "pipe",
        env: {
          ...process.env,
          AWS_ACCESS_KEY_ID: accessKeyId,
          AWS_SECRET_ACCESS_KEY: secretAccessKey,
          HAPPBUCKET_MASTER_KEY: masterKeyHex,
        },
      },
    );
    await waitForHealth(s3Port, gatewayProc, 45_000);
    timingsMs.gatewayReady = Math.round(performance.now() - tGateway);

    const endpoint = `http://host.docker.internal:${s3Port}`;

    // Version probes
    const rcloneVerRes = await runDockerAsync(["run", "--rm", RCLONE_IMAGE, "version"], "rclone version");
    const rcloneVersion = rcloneVerRes.stdout.split("\n")[0]?.trim() ?? "unknown";
    const resticVerRes = await runDockerAsync(["run", "--rm", RESTIC_IMAGE, "version"], "restic version");
    const resticVersion = resticVerRes.stdout.split("\n")[0]?.trim() ?? "unknown";

    // 1. rclone conformance suite
    const rcloneEnv = [
      "-e", "RCLONE_CONFIG_HB_TYPE=s3",
      "-e", "RCLONE_CONFIG_HB_PROVIDER=Other",
      "-e", `RCLONE_CONFIG_HB_ACCESS_KEY_ID=${accessKeyId}`,
      "-e", `RCLONE_CONFIG_HB_SECRET_ACCESS_KEY=${secretAccessKey}`,
      "-e", `RCLONE_CONFIG_HB_ENDPOINT=${endpoint}`,
      "-e", "RCLONE_CONFIG_HB_REGION=us-east-1",
      "-e", "RCLONE_CONFIG_HB_FORCE_PATH_STYLE=true",
      "-e", "RCLONE_S3_UPLOAD_CUTOFF=5M",
      "-e", "RCLONE_S3_CHUNK_SIZE=5M",
    ];
    const rcloneTimeoutFlags = ["--contimeout", "5s", "--timeout", "10s", "--low-level-retries", "1", "--retries", "1"];

    timingsMs.rcloneMkdir = (
      await runDockerAsync(["run", "--rm", ...rcloneEnv, RCLONE_IMAGE, ...rcloneTimeoutFlags, "mkdir", "hb:rclone-vault"], "rclone mkdir")
    ).elapsedMs;

    timingsMs.rcloneCopy = (
      await runDockerAsync(
        ["run", "--rm", ...rcloneEnv, "-v", `${srcDir}:/src:ro`, RCLONE_IMAGE, ...rcloneTimeoutFlags, "copy", "/src", "hb:rclone-vault/data"],
        "rclone copy",
      )
    ).elapsedMs;

    const rcloneLs1 = await runDockerAsync(
      ["run", "--rm", ...rcloneEnv, RCLONE_IMAGE, ...rcloneTimeoutFlags, "ls", "hb:rclone-vault"],
      "rclone ls",
    );
    timingsMs.rcloneLs = rcloneLs1.elapsedMs;
    assert(
      rcloneLs1.stdout.includes("data/hello.txt") &&
        rcloneLs1.stdout.includes("data/sub/nested.bin") &&
        rcloneLs1.stdout.includes("data/big.bin"),
      `rclone ls missing expected files:\n${rcloneLs1.stdout}`,
    );

    timingsMs.rcloneCheck = (
      await runDockerAsync(
        ["run", "--rm", ...rcloneEnv, "-v", `${srcDir}:/src:ro`, RCLONE_IMAGE, ...rcloneTimeoutFlags, "check", "/src", "hb:rclone-vault/data"],
        "rclone check",
      )
    ).elapsedMs;

    timingsMs.rcloneSync = (
      await runDockerAsync(
        ["run", "--rm", ...rcloneEnv, "-v", `${dstDir}:/dst`, RCLONE_IMAGE, ...rcloneTimeoutFlags, "sync", "hb:rclone-vault/data", "/dst"],
        "rclone sync",
      )
    ).elapsedMs;
    assert(sha256File(join(dstDir, "hello.txt")) === expectedHashes.hello, "rclone sync hello.txt SHA-256 mismatch");
    assert(sha256File(join(dstDir, "sub", "nested.bin")) === expectedHashes.nested, "rclone sync nested.bin SHA-256 mismatch");
    assert(sha256File(join(dstDir, "big.bin")) === expectedHashes.big, "rclone sync big.bin SHA-256 mismatch");

    timingsMs.rcloneDelete = (
      await runDockerAsync(
        ["run", "--rm", ...rcloneEnv, RCLONE_IMAGE, ...rcloneTimeoutFlags, "delete", "hb:rclone-vault/data"],
        "rclone delete",
      )
    ).elapsedMs;

    const rcloneLsEmpty = await runDockerAsync(
      ["run", "--rm", ...rcloneEnv, RCLONE_IMAGE, ...rcloneTimeoutFlags, "ls", "hb:rclone-vault"],
      "rclone ls after delete",
    );
    assert(rcloneLsEmpty.stdout.trim() === "", `Expected empty bucket after rclone delete, got: ${rcloneLsEmpty.stdout}`);

    // 2. restic conformance suite
    const resticEnv = [
      "-e", `AWS_ACCESS_KEY_ID=${accessKeyId}`,
      "-e", `AWS_SECRET_ACCESS_KEY=${secretAccessKey}`,
      "-e", "RESTIC_PASSWORD=happbucket-m3-restic-pass",
      "-e", `RESTIC_REPOSITORY=s3:${endpoint}/restic-vault/repo`,
    ];

    timingsMs.resticInit = (
      await runDockerAsync(["run", "--rm", ...resticEnv, RESTIC_IMAGE, "init"], "restic init")
    ).elapsedMs;

    // Copy /src into container-local /tmp/src before restic backup to avoid macOS VirtioFS O_NOATIME EIO
    timingsMs.resticBackup1 = (
      await runDockerAsync(
        [
          "run",
          "--rm",
          "--entrypoint",
          "sh",
          ...resticEnv,
          "-v",
          `${srcDir}:/src:ro`,
          RESTIC_IMAGE,
          "-c",
          "cp -r /src /tmp/src && restic backup /tmp/src",
        ],
        "restic backup #1",
      )
    ).elapsedMs;

    timingsMs.resticBackup2 = (
      await runDockerAsync(
        [
          "run",
          "--rm",
          "--entrypoint",
          "sh",
          ...resticEnv,
          "-v",
          `${srcDir}:/src:ro`,
          RESTIC_IMAGE,
          "-c",
          "cp -r /src /tmp/src && echo 'snapshot-2-delta' > /tmp/src/extra.txt && restic backup /tmp/src",
        ],
        "restic backup #2",
      )
    ).elapsedMs;

    timingsMs.resticCheckReadData = (
      await runDockerAsync(["run", "--rm", ...resticEnv, RESTIC_IMAGE, "check", "--read-data"], "restic check --read-data")
    ).elapsedMs;

    timingsMs.resticRestore = (
      await runDockerAsync(
        [
          "run",
          "--rm",
          "--entrypoint",
          "sh",
          ...resticEnv,
          "-v",
          `${restoreDir}:/restore`,
          RESTIC_IMAGE,
          "-c",
          "restic restore latest --target /tmp/out && cp -r /tmp/out/tmp/src/. /restore/",
        ],
        "restic restore",
      )
    ).elapsedMs;
    assert(sha256File(join(restoreDir, "hello.txt")) === expectedHashes.hello, "restic restore hello.txt SHA-256 mismatch");
    assert(sha256File(join(restoreDir, "sub", "nested.bin")) === expectedHashes.nested, "restic restore nested.bin SHA-256 mismatch");
    assert(sha256File(join(restoreDir, "big.bin")) === expectedHashes.big, "restic restore big.bin SHA-256 mismatch");

    timingsMs.resticForgetPrune = (
      await runDockerAsync(
        ["run", "--rm", ...resticEnv, RESTIC_IMAGE, "forget", "--keep-last", "1", "--prune"],
        "restic forget --prune",
      )
    ).elapsedMs;

    timingsMs.resticPostPruneCheck = (
      await runDockerAsync(
        ["run", "--rm", ...resticEnv, RESTIC_IMAGE, "check", "--read-data"],
        "restic post-prune check --read-data",
      )
    ).elapsedMs;

    console.log(
      JSON.stringify(
        {
          ok: true,
          holochainVersion: "0.7.1",
          mode: HOLOCHAIN_BIN ? "host-bin" : `docker:${DOCKER_IMAGE}`,
          rcloneVersion,
          resticVersion,
          totalMs: Math.round(performance.now() - tTotalStart),
          timingsMs,
        },
        null,
        2,
      ),
    );
  } catch (err) {
    if (gatewayProc && gatewayProc.stderr && typeof gatewayProc.stderr !== "number") {
      gatewayProc.kill("SIGTERM");
      const gwOut = await new Response(gatewayProc.stdout as ReadableStream).text().catch(() => "");
      const gwErr = await new Response(gatewayProc.stderr).text().catch(() => "");
      console.error("--- happbucket serve stdout ---\n" + gwOut + "\n--- happbucket serve stderr ---\n" + gwErr);
      gatewayProc = null;
    }
    throw err;
  } finally {
    if (gatewayProc) {
      gatewayProc.kill("SIGTERM");
      await gatewayProc.exited.catch(() => undefined);
    }
    if (conductor) {
      await conductor.stop().catch(() => undefined);
    }
    rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`check:tools failed: ${err instanceof Error ? err.stack ?? err.message : String(err)}`);
  process.exit(1);
});
