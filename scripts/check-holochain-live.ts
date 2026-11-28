#!/usr/bin/env bun
/**
 * Live end-to-end S3 conformance & persistence proof against a real Holochain 0.7.1 conductor.
 *
 * Uses `HOLOCHAIN_BIN` if set, or boots an ephemeral Docker container from
 * `cf-node-holochain071:arm64` (matching host architecture) bound strictly to `127.0.0.1`.
 */
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { ensureHappBucketCell } from "../src/holochain/cell-admin";
import { HolochainManifestStore } from "../src/manifest/holochain";
import { createSignedReadUrl, type S3Credential, signSigV4Headers } from "../src/s3/sigv4";
import { startS3Server } from "../src/server";
import { ChainBlobDriver } from "../src/storage/chain-blob";
import { LocalFsBlobDriver } from "../src/storage/local-fs";

const REPO_ROOT = resolve(import.meta.dir, "..");
const HAPP_PATH = join(REPO_ROOT, "dist", "happbucket", "happbucket.happ");
const DOCKER_IMAGE = process.env.HOLOCHAIN_DOCKER_IMAGE ?? "cf-node-holochain071:arm64";
const HOLOCHAIN_BIN = process.env.HOLOCHAIN_BIN;
const ORIGIN = "happbucket-gateway";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) {
    throw new Error(`Assertion failed: ${msg}`);
  }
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
      import("node:net")
        .then(({ connect }) => {
          const sock = connect({ host, port });
          sock.once("connect", () => {
            sock.destroy();
            res(true);
          });
          sock.once("error", () => {
            sock.destroy();
            res(false);
          });
        })
        .catch(() => res(false));
    });
    if (ok) return;
    await Bun.sleep(100);
  }
  throw new Error(`Timed out waiting for TCP ${host}:${port}`);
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

  // Inside Docker, Holochain's attachAppInterface binds 127.0.0.1:<appPort>, so a lightweight
  // TCP relay bound strictly to the container's eth0 IP forwards Docker's -p 127.0.0.1:<appPort>
  // traffic to 127.0.0.1:<appPort> without conflicting with 127.0.0.1.
  const relayScript = [
    "import asyncio, socket, subprocess, sys",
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
    throw new Error(
      `Failed to start Docker Holochain container: ${startRes.stderr.toString().trim()}`,
    );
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
    const logs = Bun.spawnSync(["docker", "logs", opts.name], { stdout: "pipe", stderr: "pipe" });
    console.error(logs.stdout.toString(), logs.stderr.toString());
    Bun.spawnSync(["docker", "rm", "-f", opts.name], { stdout: "ignore", stderr: "ignore" });
    throw err;
  }

  return {
    adminUrl: `ws://127.0.0.1:${opts.adminPort}`,
    happPathInContext: "/happ/happbucket.happ",
    async stop() {
      Bun.spawnSync(["docker", "stop", "-t", "15", opts.name], {
        stdout: "ignore",
        stderr: "ignore",
      });
      Bun.spawnSync(["docker", "rm", "-f", opts.name], {
        stdout: "ignore",
        stderr: "ignore",
      });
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

async function signedFetch(
  baseUrl: string,
  cred: S3Credential,
  method: string,
  path: string,
  opts: { body?: Uint8Array; headers?: Record<string, string> } = {},
): Promise<Response> {
  const url = new URL(`${baseUrl}${path}`);
  const body = opts.body ?? new Uint8Array(0);
  const headers = signSigV4Headers({
    method,
    url,
    headers: opts.headers,
    body,
    accessKeyId: cred.accessKeyId,
    secretAccessKey: cred.secretAccessKey,
  });
  return fetch(url.toString(), {
    method,
    headers,
    body: method === "GET" || method === "HEAD" ? undefined : new Uint8Array(body),
  });
}

async function main(): Promise<void> {
  if (!existsSync(HAPP_PATH)) {
    throw new Error(`Missing ${HAPP_PATH}; run 'bun run build:zomes' first`);
  }

  const workDir = mkdtempSync(join(tmpdir(), "happbucket-hc-live-"));
  const conductorDir = join(workDir, "conductor");
  const blobDir = join(workDir, "blobs");
  mkdirSync(conductorDir, { recursive: true });
  mkdirSync(blobDir, { recursive: true });

  const passphrase = randomBytes(24).toString("hex");
  const masterKey = new Uint8Array(randomBytes(32));
  const cred: S3Credential = {
    accessKeyId: `HBKLIVE${randomBytes(4).toString("hex").toUpperCase()}`,
    secretAccessKey: randomBytes(24).toString("hex"),
    grantTag: "happbucket-s3",
    active: true,
  };

  let adminPort = await allocateFreePort();
  let appPort = await allocateFreePort();
  while (appPort === adminPort) appPort = await allocateFreePort();

  const containerPrefix = `happbucket-hc-live-${process.pid}-${randomBytes(3).toString("hex")}`;
  let conductor: ConductorHandle | null = null;
  let server: ReturnType<typeof startS3Server> | null = null;
  let store: HolochainManifestStore | null = null;
  let cellAdmin: Awaited<ReturnType<typeof ensureHappBucketCell>> | null = null;

  const bootConductor = async (suffix: string, ports: { admin: number; app: number }) => {
    if (HOLOCHAIN_BIN) {
      return startHostConductor({
        bin: HOLOCHAIN_BIN,
        conductorDir,
        adminPort: ports.admin,
        passphrase,
      });
    }
    return startDockerConductor({
      name: `${containerPrefix}-${suffix}`,
      conductorDir,
      adminPort: ports.admin,
      appPort: ports.app,
      passphrase,
    });
  };

  const tStart = performance.now();
  try {
    conductor = await bootConductor("run1", { admin: adminPort, app: appPort });
    cellAdmin = await ensureHappBucketCell({
      adminUrl: conductor.adminUrl,
      happPath: conductor.happPathInContext,
      appId: "happbucket",
      appPort,
      origin: ORIGIN,
    });
    store = await HolochainManifestStore.connect({
      appUrl: cellAdmin.appUrl,
      token: cellAdmin.token,
      cellId: cellAdmin.cellId,
      origin: ORIGIN,
    });

    // Verify zome attestation works on live Holochain 0.7.1 cell
    const attestChallenge = `happbucket-cell-attestation/1\nnonce=${randomBytes(8).toString("hex")}`;
    const signature = await store.attest(attestChallenge);
    assert(signature instanceof Uint8Array && signature.byteLength === 64, "attest signature must be 64 bytes");

    const blobDriver = new LocalFsBlobDriver(blobDir);
    server = startS3Server({
      manifestStore: store,
      blobDriver,
      credentials: [cred],
      masterKey,
      port: 0,
    });
    const baseUrl = `http://127.0.0.1:${server.port}`;

    // 1. PUT bucket & HEAD bucket
    const mkBucket = await signedFetch(baseUrl, cred, "PUT", "/live-vault");
    assert(mkBucket.status === 200, `PUT bucket expected 200, got ${mkBucket.status}`);
    const headBucket = await signedFetch(baseUrl, cred, "HEAD", "/live-vault");
    assert(headBucket.status === 200, `HEAD bucket expected 200, got ${headBucket.status}`);

    // 2. PUT object + HEAD + GET (verify SHA-256 + ETag + manifest persisted in Holochain)
    const retainPayload = new Uint8Array(randomBytes(256 * 1024 + 31));
    const retainSha = sha256Hex(retainPayload);
    const putRetain = await signedFetch(baseUrl, cred, "PUT", "/live-vault/retain/backup.bin", {
      body: retainPayload,
      headers: { "content-type": "application/octet-stream" },
    });
    assert(putRetain.status === 200, `PUT object expected 200, got ${putRetain.status}`);
    const retainEtag = putRetain.headers.get("etag");
    assert(retainEtag, "PUT object missing etag");

    const headRetain = await signedFetch(baseUrl, cred, "HEAD", "/live-vault/retain/backup.bin");
    assert(headRetain.status === 200, `HEAD object expected 200, got ${headRetain.status}`);
    assert(
      headRetain.headers.get("content-length") === String(retainPayload.byteLength),
      "HEAD content-length mismatch",
    );
    assert(headRetain.headers.get("etag") === retainEtag, "HEAD etag mismatch");

    const getRetain = await signedFetch(baseUrl, cred, "GET", "/live-vault/retain/backup.bin");
    assert(getRetain.status === 200, `GET object expected 200, got ${getRetain.status}`);
    const gotRetainBytes = new Uint8Array(await getRetain.arrayBuffer());
    assert(sha256Hex(gotRetainBytes) === retainSha, "GET object SHA-256 mismatch");

    const manifest = await store.getManifest("live-vault", "retain/backup.bin");
    assert(manifest && manifest.plaintextSha256 === retainSha, "Manifest not persisted in Holochain");

    // 3. 10.5 MiB 3-part Multipart Upload + cross-chunk Range 206
    const initMp = await signedFetch(baseUrl, cred, "POST", "/live-vault/big/archive.bin?uploads", {
      headers: { "content-type": "application/octet-stream" },
    });
    assert(initMp.status === 200, `Multipart init expected 200, got ${initMp.status}`);
    const uploadId = /<UploadId>([^<]+)<\/UploadId>/.exec(await initMp.text())?.[1];
    assert(uploadId, "Multipart init missing UploadId");

    const p1 = new Uint8Array(randomBytes(5 * 1024 * 1024));
    const p2 = new Uint8Array(randomBytes(5 * 1024 * 1024));
    const p3 = new Uint8Array(randomBytes(512 * 1024));
    const mpExpected = new Uint8Array(p1.byteLength + p2.byteLength + p3.byteLength);
    mpExpected.set(p1, 0);
    mpExpected.set(p2, p1.byteLength);
    mpExpected.set(p3, p1.byteLength + p2.byteLength);

    const etags: string[] = [];
    for (const [idx, data] of [p1, p2, p3].entries()) {
      const partRes = await signedFetch(
        baseUrl,
        cred,
        "PUT",
        `/live-vault/big/archive.bin?partNumber=${idx + 1}&uploadId=${encodeURIComponent(uploadId)}`,
        { body: data },
      );
      assert(partRes.status === 200, `UploadPart #${idx + 1} expected 200, got ${partRes.status}`);
      const etag = partRes.headers.get("etag");
      assert(etag, `UploadPart #${idx + 1} missing ETag`);
      etags.push(etag);
    }

    const completeXml = [
      "<CompleteMultipartUpload>",
      ...etags.map((etag, i) => `<Part><PartNumber>${i + 1}</PartNumber><ETag>${etag}</ETag></Part>`),
      "</CompleteMultipartUpload>",
    ].join("");
    const compRes = await signedFetch(
      baseUrl,
      cred,
      "POST",
      `/live-vault/big/archive.bin?uploadId=${encodeURIComponent(uploadId)}`,
      { body: new TextEncoder().encode(completeXml) },
    );
    assert(compRes.status === 200, `CompleteMultipartUpload expected 200, got ${compRes.status}`);

    const rangeStart = 4194000;
    const rangeEnd = 4195000;
    const rangeRes = await signedFetch(baseUrl, cred, "GET", "/live-vault/big/archive.bin", {
      headers: { range: `bytes=${rangeStart}-${rangeEnd}` },
    });
    assert(rangeRes.status === 206, `Range read expected 206, got ${rangeRes.status}`);
    const rangeBytes = new Uint8Array(await rangeRes.arrayBuffer());
    assert(
      Buffer.from(rangeBytes).equals(Buffer.from(mpExpected.subarray(rangeStart, rangeEnd + 1))),
      "Cross-chunk Range 206 bytes mismatch",
    );

    // 4. ListObjectsV2 (prefix, delimiter=/, CommonPrefixes, hb1: continuation-token pagination)
    await signedFetch(baseUrl, cred, "PUT", "/list-vault");
    const listKeys = ["docs/2026/a.txt", "docs/2026/b.txt", "docs/2025/c.txt", "images/logo.png", "readme.md"];
    for (const k of listKeys) {
      const r = await signedFetch(baseUrl, cred, "PUT", `/list-vault/${k}`, {
        body: new TextEncoder().encode(k),
      });
      assert(r.status === 200, `PUT list-vault/${k} expected 200, got ${r.status}`);
    }

    const page1 = await signedFetch(baseUrl, cred, "GET", "/list-vault?list-type=2&delimiter=%2F&max-keys=2");
    assert(page1.status === 200, `ListObjectsV2 page1 expected 200, got ${page1.status}`);
    const xml1 = await page1.text();
    assert(xml1.includes("<IsTruncated>true</IsTruncated>"), "ListObjectsV2 page1 should be truncated");
    assert(xml1.includes("<Prefix>docs/</Prefix>"), "ListObjectsV2 page1 missing docs/");
    assert(xml1.includes("<Prefix>images/</Prefix>"), "ListObjectsV2 page1 missing images/");
    const token = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(xml1)?.[1];
    assert(token && token.startsWith("hb1:"), `Expected hb1: continuation token, got ${token}`);

    const page2 = await signedFetch(
      baseUrl,
      cred,
      "GET",
      `/list-vault?list-type=2&delimiter=%2F&max-keys=2&continuation-token=${encodeURIComponent(token)}`,
    );
    assert(page2.status === 200, `ListObjectsV2 page2 expected 200, got ${page2.status}`);
    const xml2 = await page2.text();
    assert(xml2.includes("<IsTruncated>false</IsTruncated>"), "ListObjectsV2 page2 should not be truncated");
    assert(xml2.includes("<Key>readme.md</Key>"), "ListObjectsV2 page2 missing readme.md");

    const prefixPage = await signedFetch(
      baseUrl,
      cred,
      "GET",
      "/list-vault?list-type=2&prefix=docs%2F2026%2F",
    );
    assert(prefixPage.status === 200, `ListObjectsV2 prefix expected 200, got ${prefixPage.status}`);
    const prefixXml = await prefixPage.text();
    assert(prefixXml.includes("<Key>docs/2026/a.txt</Key>") && prefixXml.includes("<Key>docs/2026/b.txt</Key>"), "Prefix filter mismatch");

    // 5. DELETE retires manifest on Holochain (GET -> 404) AND removes local ciphertext chunks
    const deleteTargets: Array<[string, string]> = [
      ["live-vault", "big/archive.bin"],
      ...listKeys.map((k): [string, string] => ["list-vault", k]),
    ];
    for (const [b, k] of deleteTargets) {
      const del = await signedFetch(baseUrl, cred, "DELETE", `/${b}/${k}`);
      assert(del.status === 204, `DELETE /${b}/${k} expected 204, got ${del.status}`);
    }
    const afterDelGet = await signedFetch(baseUrl, cred, "GET", "/live-vault/big/archive.bin");
    assert(afterDelGet.status === 404, `GET deleted object expected 404, got ${afterDelGet.status}`);

    // Only live-vault/retain/backup.bin remains; let's verify exact blob count = 1, then test dedicated zero-blob vault delete too
    const statsWithRetain = await blobDriver.stats();
    assert(statsWithRetain.blobCount === 1, `Expected 1 retained blob, got ${statsWithRetain.blobCount}`);

    // Delete and verify 0 blobs, then re-PUT retain object for restart persistence proof
    const delRetain = await signedFetch(baseUrl, cred, "DELETE", "/live-vault/retain/backup.bin");
    assert(delRetain.status === 204, "DELETE retain object expected 204");
    const zeroStats = await blobDriver.stats();
    assert(
      zeroStats.blobCount === 0 && zeroStats.totalBytes === 0,
      `Expected 0 blobs / 0 bytes after delete, got ${JSON.stringify(zeroStats)}`,
    );

    const rePutRetain = await signedFetch(baseUrl, cred, "PUT", "/live-vault/retain/backup.bin", {
      body: retainPayload,
      headers: { "content-type": "application/octet-stream" },
    });
    assert(rePutRetain.status === 200, "Re-PUT retain object expected 200");

    const fsStatsBeforeModeA = await blobDriver.stats();
    // 5b. Mode A pure-chain vault (< 500 MiB, zero external FS/R2 blobs)
    const modeAServer = startS3Server({
      manifestStore: store,
      blobDriver: new ChainBlobDriver({
        manifestStore: store,
        partSizeBytes: 256 * 1024,
        maxVaultBytes: 10 * 1024 * 1024,
      }),
      credentials: [cred],
      masterKey,
      chunkSizeBytes: 64 * 1024,
      port: 0,
    });
    const modeABaseUrl = `http://127.0.0.1:${modeAServer.port}`;
    const modeAPayload = new Uint8Array(randomBytes(600 * 1024 + 19));
    const modeASha = sha256Hex(modeAPayload);
    try {
      assert((await signedFetch(modeABaseUrl, cred, "PUT", "/mode-a-vault")).status === 200, "Mode A PUT bucket failed");
      assert(
        (await signedFetch(modeABaseUrl, cred, "PUT", "/mode-a-vault/chain/retained.bin", {
          body: modeAPayload,
          headers: { "content-type": "application/octet-stream" },
        })).status === 200,
        "Mode A PUT object failed",
      );
      const modeAGet = await signedFetch(modeABaseUrl, cred, "GET", "/mode-a-vault/chain/retained.bin");
      assert(modeAGet.status === 200, "Mode A GET object failed");
      assert(sha256Hex(new Uint8Array(await modeAGet.arrayBuffer())) === modeASha, "Mode A GET SHA-256 mismatch");

      const mStart = 256 * 1024 - 512;
      const mEnd = 256 * 1024 + 1024;
      const modeARange = await signedFetch(modeABaseUrl, cred, "GET", "/mode-a-vault/chain/retained.bin", {
        headers: { range: `bytes=${mStart}-${mEnd}` },
      });
      assert(modeARange.status === 206, `Mode A Range expected 206, got ${modeARange.status}`);
      assert(
        Buffer.from(new Uint8Array(await modeARange.arrayBuffer())).equals(
          Buffer.from(modeAPayload.subarray(mStart, mEnd + 1)),
        ),
        "Mode A cross-part Range 206 mismatch",
      );

      assert(
        (await signedFetch(modeABaseUrl, cred, "PUT", "/mode-a-vault/chain/temp.txt", {
          body: new TextEncoder().encode("ephemeral"),
        })).status === 200,
        "Mode A PUT temp.txt failed",
      );
      const modeAList = await signedFetch(modeABaseUrl, cred, "GET", "/mode-a-vault?list-type=2&prefix=chain%2F");
      assert(modeAList.status === 200, "Mode A ListObjectsV2 failed");
      const modeAListXml = await modeAList.text();
      assert(
        modeAListXml.includes("<Key>chain/retained.bin</Key>") &&
          modeAListXml.includes("<Key>chain/temp.txt</Key>"),
        "Mode A ListObjectsV2 missing keys",
      );
      assert((await signedFetch(modeABaseUrl, cred, "DELETE", "/mode-a-vault/chain/temp.txt")).status === 204, "Mode A DELETE failed");
      assert((await signedFetch(modeABaseUrl, cred, "GET", "/mode-a-vault/chain/temp.txt")).status === 404, "Mode A deleted key should 404");
      const fsStatsAfterModeA = await blobDriver.stats();
      assert(
        fsStatsAfterModeA.blobCount === fsStatsBeforeModeA.blobCount &&
          fsStatsAfterModeA.totalBytes === fsStatsBeforeModeA.totalBytes,
        "Mode A must write zero external FS blobs",
      );
    } finally {
      modeAServer.stop(true);
    }

    // 6. Presigned read URL succeeds 200, then revokeGrant cuts BOTH presigned GET and header SigV4 to 403
    const presigned = createSignedReadUrl({
      baseUrl,
      bucket: "live-vault",
      key: "retain/backup.bin",
      accessKeyId: cred.accessKeyId,
      secretAccessKey: cred.secretAccessKey,
      expiresInSeconds: 300,
    });
    const preOk = await fetch(presigned);
    assert(preOk.status === 200, `Presigned GET before revoke expected 200, got ${preOk.status}`);
    assert(sha256Hex(new Uint8Array(await preOk.arrayBuffer())) === retainSha, "Presigned GET SHA-256 mismatch");

    await store.revokeGrant("happbucket-s3", cred.accessKeyId, "live-proof-revoke");

    const preRevoked = await fetch(presigned);
    assert(preRevoked.status === 403, `Presigned GET after revoke expected 403, got ${preRevoked.status}`);
    const hdrRevoked = await signedFetch(baseUrl, cred, "HEAD", "/live-vault/retain/backup.bin");
    assert(hdrRevoked.status === 403, `Header HEAD after revoke expected 403, got ${hdrRevoked.status}`);

    // 7. Conductor restart persistence against SAME persisted temp conductor dir
    server.stop(true);
    server = null;
    await store.close();
    store = null;
    await cellAdmin.closeAdmin();
    cellAdmin = null;
    await conductor.stop();
    conductor = null;

    adminPort = await allocateFreePort();
    appPort = await allocateFreePort();
    while (appPort === adminPort) appPort = await allocateFreePort();

    conductor = await bootConductor("run2", { admin: adminPort, app: appPort });
    cellAdmin = await ensureHappBucketCell({
      adminUrl: conductor.adminUrl,
      happPath: conductor.happPathInContext,
      appId: "happbucket",
      appPort,
      origin: ORIGIN,
    });
    store = await HolochainManifestStore.connect({
      appUrl: cellAdmin.appUrl,
      token: cellAdmin.token,
      cellId: cellAdmin.cellId,
      origin: ORIGIN,
    });

    // Fresh credential for reading retained object after restart, plus verify revoked cred stays 403!
    const cred2: S3Credential = {
      accessKeyId: `HBKLIVE2${randomBytes(3).toString("hex").toUpperCase()}`,
      secretAccessKey: randomBytes(24).toString("hex"),
      grantTag: "happbucket-s3",
      active: true,
    };

    server = startS3Server({
      manifestStore: store,
      blobDriver: new LocalFsBlobDriver(blobDir),
      credentials: [cred, cred2],
      masterKey,
      port: 0,
    });
    const baseUrl2 = `http://127.0.0.1:${server.port}`;

    // Revoked key from run1 MUST still fail 403 (persisted GrantRevocation on Holochain source chain!)
    const stillRevoked = await signedFetch(baseUrl2, cred, "GET", "/live-vault/retain/backup.bin");
    assert(stillRevoked.status === 403, `Revoked key after restart expected 403, got ${stillRevoked.status}`);

    const stillRevokedPresigned = await fetch(
      createSignedReadUrl({
        baseUrl: baseUrl2,
        bucket: "live-vault",
        key: "retain/backup.bin",
        accessKeyId: cred.accessKeyId,
        secretAccessKey: cred.secretAccessKey,
        expiresInSeconds: 300,
      }),
    );
    assert(
      stillRevokedPresigned.status === 403,
      `Revoked presigned URL after restart expected 403, got ${stillRevokedPresigned.status}`,
    );

    // Retained object still reads back byte-for-byte with SHA-256 intact under active credential
    const afterRestartGet = await signedFetch(baseUrl2, cred2, "GET", "/live-vault/retain/backup.bin");
    assert(
      afterRestartGet.status === 200,
      `GET retained object after restart expected 200, got ${afterRestartGet.status}`,
    );
    const restartedBytes = new Uint8Array(await afterRestartGet.arrayBuffer());
    assert(
      sha256Hex(restartedBytes) === retainSha,
      "Retained object SHA-256 mismatch after conductor restart",
    );

    // Verify Mode A pure-chain object persisted across conductor restart with zero external FS blobs
    const modeAServer2 = startS3Server({
      manifestStore: store,
      blobDriver: new ChainBlobDriver({
        manifestStore: store,
        partSizeBytes: 256 * 1024,
        maxVaultBytes: 10 * 1024 * 1024,
      }),
      credentials: [cred2],
      masterKey,
      chunkSizeBytes: 64 * 1024,
      port: 0,
    });
    try {
      const modeARestartGet = await signedFetch(
        `http://127.0.0.1:${modeAServer2.port}`,
        cred2,
        "GET",
        "/mode-a-vault/chain/retained.bin",
      );
      assert(
        modeARestartGet.status === 200,
        `Mode A GET after conductor restart expected 200, got ${modeARestartGet.status}`,
      );
      assert(
        sha256Hex(new Uint8Array(await modeARestartGet.arrayBuffer())) === modeASha,
        "Mode A SHA-256 mismatch after conductor restart",
      );
      const modeATempGone = await signedFetch(
        `http://127.0.0.1:${modeAServer2.port}`,
        cred2,
        "GET",
        "/mode-a-vault/chain/temp.txt",
      );
      assert(modeATempGone.status === 404, "Mode A deleted object must stay 404 after restart");
    } finally {
      modeAServer2.stop(true);
    }

    const elapsedMs = Math.round(performance.now() - tStart);
    console.log(
      JSON.stringify(
        {
          ok: true,
          holochainVersion: "0.7.1",
          mode: HOLOCHAIN_BIN ? "host-bin" : `docker:${DOCKER_IMAGE}`,
          elapsedMs,
          checks: {
            attestBytes: signature.byteLength,
            multipartBytes: mpExpected.byteLength,
            crossChunkRangeBytes: rangeBytes.byteLength,
            listPaginationTokenPrefix: "hb1:",
            postDeleteBlobCount: zeroStats.blobCount,
            postDeleteTotalBytes: zeroStats.totalBytes,
            modeAPureChainBytes: modeAPayload.byteLength,
            modeAPersistedAfterRestart: true,
            revokedAfterRestartStatus: stillRevoked.status,
            retainedObjectSha256Verified: true,
          },
        },
        null,
        2,
      ),
    );
  } finally {
    if (server) server.stop(true);
    if (store) await store.close().catch(() => undefined);
    if (cellAdmin) await cellAdmin.closeAdmin().catch(() => undefined);
    if (conductor) await conductor.stop().catch(() => undefined);
    rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`check:holochain failed: ${err instanceof Error ? err.stack ?? err.message : String(err)}`);
  process.exit(1);
});
