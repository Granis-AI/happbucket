#!/usr/bin/env bun
/**
 * `happbucket` command line.
 *
 *   happbucket dev   [--port 9000] [--host 127.0.0.1] [--data ./happbucket-data]
 *   happbucket serve [--port 9000] [--host 127.0.0.1] [--data ./happbucket-data]
 *                    [--admin-url ws://127.0.0.1:4444] [--happ ./dist/happbucket/happbucket.happ]
 *                    [--master-key-file ./master.key]
 *
 * Keys are read from the environment and never printed or written to disk. The same two variables
 * every S3 client already uses are accepted, so one pair of exports serves the gateway and the client.
 */
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ensureHappBucketCell } from "./holochain/cell-admin";
import { HolochainManifestStore } from "./manifest/holochain";
import { MemoryManifestStore } from "./manifest/memory";
import { createS3Router } from "./s3/router";
import type { S3Credential } from "./s3/sigv4";
import type { BlobDriver } from "./storage/driver";
import { ChainBlobDriver } from "./storage/chain-blob";
import { LocalFsBlobDriver } from "./storage/local-fs";
import { R2BlobDriver } from "./storage/r2";
import { R2S3Bucket } from "./storage/r2-s3";

const VERSION = "0.1.0";

const HELP = `happbucket ${VERSION}: S3-compatible storage anchored to a Holochain cell

Usage
  happbucket dev   [--port 9000] [--host 127.0.0.1] [--data ./happbucket-data]
  happbucket serve [--port 9000] [--host 127.0.0.1] [--data ./happbucket-data]
                   [--admin-url ws://127.0.0.1:4444] [--happ ./dist/happbucket/happbucket.happ]
                   [--master-key-file ./master.key]
  happbucket --help | --version

dev     Run the S3 gateway on this machine for evaluation. Files are sealed into
        4 MiB encrypted chunks in the data folder. The object index and the
        encryption key live in memory, so every start is a clean slate and the
        data folder is emptied on start.

serve   Run the persistent S3 gateway backed by a live Holochain 0.7.1 conductor
        cell (AdminWebsocket + AppWebsocket) and local encrypted blob chunks.
        Requires HAPPBUCKET_MASTER_KEY (64-char hex) or --master-key-file.

Keys    Set an access key pair in the environment before starting:
          export AWS_ACCESS_KEY_ID="dev-$(openssl rand -hex 4)"
          export AWS_SECRET_ACCESS_KEY="$(openssl rand -hex 20)"
        The gateway reads these two variables and never prints the secret.
`;

const DEV_FLAGS = ["port", "host", "data"] as const;
const SERVE_FLAGS = ["port", "host", "data", "blob-driver", "admin-url", "app-port", "happ", "master-key-file"] as const;
const DEV_MARKER = ".happbucket-dev";

/** Strict flag parsing: `--name value` or `--name=value`; anything unrecognised is an error. */
function parseFlags<T extends readonly string[]>(
  args: string[],
  allowedFlags: T,
): Partial<Record<T[number], string>> {
  const flags: Partial<Record<T[number], string>> = {};
  const allowedList = allowedFlags.map((f) => `--${f}`).join(", ");
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? "";
    const match = /^--([a-z-]+)(?:=(.*))?$/.exec(arg);
    const name = match?.[1];
    if (!name || !allowedFlags.includes(name)) {
      throw new Error(`unknown argument "${arg}". Options: ${allowedList}`);
    }
    let value = match?.[2];
    if (value === undefined) {
      value = args[i + 1];
      i += 1;
    }
    if (!value || value.startsWith("--")) throw new Error(`--${name} needs a value`);
    flags[name as T[number]] = value;
  }
  return flags;
}

/**
 * The index and the encryption key do not survive a restart, so anything left in the data folder is
 * unreadable. A folder this command created is emptied; any other non-empty folder is refused, and so
 * is a folder a running gateway is still using (its process id is kept in the marker file).
 */
function claimDataDir(dataDir: string): void {
  mkdirSync(dataDir, { recursive: true });
  const marker = join(dataDir, DEV_MARKER);
  const entries = readdirSync(dataDir);
  if (entries.length > 0 && !existsSync(marker)) {
    throw new Error(`${dataDir} is not empty and was not created by "happbucket dev". Choose an empty folder with --data`);
  }
  if (existsSync(marker)) {
    const owner = Number(/^pid=(\d+)$/m.exec(readFileSync(marker, "utf8"))?.[1]);
    if (owner && owner !== process.pid && isRunning(owner)) {
      throw new Error(`${dataDir} is in use by a running gateway (process ${owner}). Stop it first, or choose another folder with --data. If no gateway is running, delete the folder and start again`);
    }
  }
  for (const entry of entries) {
    if (entry !== DEV_MARKER) rmSync(join(dataDir, entry), { recursive: true, force: true });
  }
  writeFileSync(marker, `Evaluation data for \`happbucket dev\`. This folder is emptied on every start.\npid=${process.pid}\n`);
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function fail(message: string): never {
  console.error(`happbucket: ${message}`);
  process.exit(1);
}

function readCredentialsFromEnv(): { accessKeyId: string; secretAccessKey: string } {
  const accessKeyId = process.env.AWS_ACCESS_KEY_ID;
  const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY;
  if (!accessKeyId || !secretAccessKey) {
    fail(
      [
        "set an access key pair first, then start again:",
        '  export AWS_ACCESS_KEY_ID="dev-$(openssl rand -hex 4)"',
        '  export AWS_SECRET_ACCESS_KEY="$(openssl rand -hex 20)"',
      ].join("\n"),
    );
  }
  if (secretAccessKey.length < 16) fail("AWS_SECRET_ACCESS_KEY must be at least 16 characters");
  return { accessKeyId, secretAccessKey };
}

function readAllCredentialsFromEnv(): S3Credential[] {
  const primary = readCredentialsFromEnv();
  const credentials: S3Credential[] = [
    { ...primary, grantTag: "happbucket-s3", active: true },
  ];

  const key2 = process.env.AWS_ACCESS_KEY_ID_2?.trim();
  const secret2 = process.env.AWS_SECRET_ACCESS_KEY_2?.trim();
  if (key2 && secret2) {
    if (secret2.length < 16) fail("AWS_SECRET_ACCESS_KEY_2 must be at least 16 characters");
    credentials.push({
      accessKeyId: key2,
      secretAccessKey: secret2,
      grantTag: "happbucket-s3-2",
      active: true,
    });
  }

  const rawJson = process.env.S3_CREDENTIALS_JSON?.trim();
  if (rawJson) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      fail("S3_CREDENTIALS_JSON must be valid JSON");
    }
    if (!Array.isArray(parsed)) {
      fail("S3_CREDENTIALS_JSON must be a JSON array");
    }
    for (const item of parsed) {
      if (
        !item ||
        typeof item !== "object" ||
        typeof (item as { accessKeyId?: unknown }).accessKeyId !== "string" ||
        typeof (item as { secretAccessKey?: unknown }).secretAccessKey !== "string"
      ) {
        fail("Each entry in S3_CREDENTIALS_JSON must have accessKeyId and secretAccessKey strings");
      }
      const entry = item as { accessKeyId: string; secretAccessKey: string; grantTag?: string; active?: boolean };
      if (!credentials.some((c) => c.accessKeyId === entry.accessKeyId)) {
        credentials.push({
          accessKeyId: entry.accessKeyId,
          secretAccessKey: entry.secretAccessKey,
          grantTag: entry.grantTag ?? "happbucket-s3",
          active: entry.active ?? true,
        });
      }
    }
  }

  return credentials;
}

function createServeBlobDriver(
  mode: string,
  dataDir: string,
  manifestStore?: HolochainManifestStore,
): { blobDriver: BlobDriver; label: string } {
  if (mode === "local-fs") {
    return { blobDriver: new LocalFsBlobDriver(dataDir), label: `local-fs (${dataDir})` };
  }
  if (mode === "chain") {
    if (!manifestStore) {
      throw new Error("--blob-driver chain requires connected Holochain manifestStore");
    }
    return {
      blobDriver: new ChainBlobDriver({ manifestStore }),
      label: "chain (Mode A pure Holochain source chain parts)",
    };
  }
  if (mode === "r2") {
    const endpoint = process.env.R2_S3_ENDPOINT?.trim() ?? "";
    const bucket = process.env.R2_BUCKET?.trim() ?? "";
    const accessKeyId = process.env.R2_ACCESS_KEY_ID?.trim() ?? "";
    const secretAccessKey = process.env.R2_SECRET_ACCESS_KEY?.trim() ?? "";
    const prefix = process.env.R2_BLOBS_PREFIX?.trim();
    if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) {
      fail("--blob-driver r2 requires R2_S3_ENDPOINT, R2_BUCKET, R2_ACCESS_KEY_ID, and R2_SECRET_ACCESS_KEY");
    }
    const r2Bucket = new R2S3Bucket({ endpoint, bucket, accessKeyId, secretAccessKey });
    return {
      blobDriver: new R2BlobDriver({ bucket: r2Bucket, prefix }),
      label: `r2 (${bucket}/${prefix ? `${prefix.replace(/^\/+|\/+$/g, "")}/` : ""}blobs/)`,
    };
  }
  fail(`unknown --blob-driver "${mode}". Expected local-fs, r2, or chain`);
}

function readMasterKey(masterKeyFile?: string): Uint8Array {
  let rawHex: string | undefined;
  if (masterKeyFile) {
    const resolved = resolve(masterKeyFile);
    if (!existsSync(resolved)) {
      fail(`master key file not found: ${resolved}`);
    }
    rawHex = readFileSync(resolved, "utf8").trim();
  } else {
    rawHex = process.env.HAPPBUCKET_MASTER_KEY?.trim();
  }

  if (!rawHex || !/^[0-9a-f]{64}$/i.test(rawHex)) {
    fail("master key must be a 64-character hex string via --master-key-file or HAPPBUCKET_MASTER_KEY");
  }
  return new Uint8Array(Buffer.from(rawHex, "hex"));
}

function dev(args: string[]): void {
  const flags = parseFlags(args, DEV_FLAGS);
  const port = Number(flags.port ?? process.env.PORT ?? "9000");
  const host = flags.host ?? process.env.HOST ?? "127.0.0.1";
  const dataDir = resolve(flags.data ?? "./happbucket-data");
  if (!Number.isInteger(port) || port < 1 || port > 65535) fail(`--port must be between 1 and 65535`);

  const { accessKeyId, secretAccessKey } = readCredentialsFromEnv();

  // Bind the port before touching the data folder, so a failed start never disturbs a running gateway.
  let router: ((req: Request) => Response | Promise<Response>) | null = null;
  const server = Bun.serve({
    hostname: host,
    port,
    async fetch(req) {
      const url = new URL(req.url);
      if (!router) return new Response("Starting\n", { status: 503 });
      if (req.method === "GET" && url.pathname === "/health") {
        return Response.json({ ok: true, service: "happbucket", mode: "dev", blobDriver: "local-fs", manifestStore: "memory" });
      }
      return router(req);
    },
  });

  try {
    claimDataDir(dataDir);
  } catch (error) {
    server.stop(true);
    throw error;
  }
  router = createS3Router({
    manifestStore: new MemoryManifestStore(),
    blobDriver: new LocalFsBlobDriver(dataDir),
    credentials: [{ accessKeyId, secretAccessKey, grantTag: "happbucket-s3-dev" }],
    masterKey: randomBytes(32),
  });

  const endpoint = `http://${host.includes(":") ? `[${host}]` : host}:${server.port}`;
  console.log(
    [
      `hAppBucket ${VERSION} is serving S3 at ${endpoint}`,
      `  access key   ${accessKeyId} (secret read from AWS_SECRET_ACCESS_KEY)`,
      `  data         ${dataDir} (1 file per object, sealed in 4 MiB AES-256-GCM chunks)`,
      `  index        in memory: evaluation mode, every start is a clean slate`,
      "",
      "From a shell that has the same 2 variables set (start with a trailing & to keep using this one):",
      `  export AWS_ENDPOINT_URL=${endpoint} AWS_DEFAULT_REGION=us-east-1`,
      "  aws s3 mb s3://demo",
      "  aws s3 cp ./any-file s3://demo/any-file",
      "  aws s3 ls s3://demo",
      "",
      "Stop with Ctrl+C, or with kill %1 if you started it with a trailing &.",
    ].join("\n"),
  );
}

async function serve(args: string[]): Promise<void> {
  const flags = parseFlags(args, SERVE_FLAGS);
  const port = Number(flags.port ?? process.env.PORT ?? "9000");
  const host = flags.host ?? process.env.HOST ?? "127.0.0.1";
  const dataDir = resolve(flags.data ?? "./happbucket-data");
  const adminUrl = flags["admin-url"] ?? process.env.HOLOCHAIN_ADMIN_URL ?? "ws://127.0.0.1:4444";
  const appPortRaw = flags["app-port"] ?? process.env.HOLOCHAIN_APP_PORT;
  const appPort = appPortRaw ? Number(appPortRaw) : undefined;
  if (appPort !== undefined && (!Number.isInteger(appPort) || appPort < 1 || appPort > 65535)) {
    fail("--app-port must be between 1 and 65535");
  }
  const happPath = resolve(flags.happ ?? "./dist/happbucket/happbucket.happ");
  if (!Number.isInteger(port) || port < 1 || port > 65535) fail(`--port must be between 1 and 65535`);
  if (!existsSync(happPath)) fail(`hApp bundle not found: ${happPath}`);

  const blobDriverMode = flags["blob-driver"] ?? process.env.HAPPBUCKET_BLOB_DRIVER ?? "local-fs";
  const credentials = readAllCredentialsFromEnv();
  const masterKey = readMasterKey(flags["master-key-file"]);

  mkdirSync(dataDir, { recursive: true });

  const cell = await ensureHappBucketCell({
    adminUrl,
    happPath,
    ...(appPort !== undefined ? { appPort } : {}),
  });

  let manifestStore: HolochainManifestStore;
  try {
    manifestStore = await HolochainManifestStore.connect({
      appUrl: cell.appUrl,
      token: cell.token,
      cellId: cell.cellId,
    });
  } catch (err) {
    await cell.closeAdmin().catch(() => undefined);
    throw err;
  }

  let blobDriver: BlobDriver;
  let blobDriverLabel: string;
  try {
    ({ blobDriver, label: blobDriverLabel } = createServeBlobDriver(
      blobDriverMode,
      dataDir,
      manifestStore,
    ));
  } catch (err) {
    await manifestStore.close().catch(() => undefined);
    await cell.closeAdmin().catch(() => undefined);
    throw err;
  }

  const router = createS3Router({
    manifestStore,
    blobDriver,
    credentials,
    masterKey,
    trustForwardedHost: process.env.HAPPBUCKET_TRUST_FORWARDED_HOST === "1",
  });

  const server = Bun.serve({
    hostname: host,
    port,
    maxRequestBodySize: 128 * 1024 * 1024,
    idleTimeout: 255,
    async fetch(req) {
      const url = new URL(req.url);
      if (req.method === "GET" && url.pathname === "/health") {
        return Response.json({
          ok: true,
          service: "happbucket",
          mode: "serve",
          blobDriver: blobDriverMode,
          manifestStore: "holochain",
        });
      }
      if (req.method === "GET" && url.pathname === "/_internal/manifest") {
        const bucket = url.searchParams.get("bucket") ?? "";
        const key = url.searchParams.get("key") ?? "";
        if (!bucket || !key) {
          return Response.json({ ok: false, error: "bucket and key required" }, { status: 400 });
        }
        const manifest = await manifestStore.getManifest(bucket, key);
        if (!manifest) {
          return Response.json({ ok: false, error: "not_found" }, { status: 404 });
        }
        return Response.json({ ok: true, manifest });
      }
      if (req.method === "GET" && url.pathname === "/_internal/list") {
        const bucket = url.searchParams.get("bucket") ?? "";
        if (!bucket) {
          return Response.json({ ok: false, error: "bucket required" }, { status: 400 });
        }
        const bucketRec = await manifestStore.getBucket(bucket);
        if (!bucketRec) {
          return Response.json({ ok: true, bucketExists: false, manifests: [] });
        }
        const manifests = [];
        let continuationToken: string | undefined;
        do {
          const page = await manifestStore.listManifests({ bucket, continuationToken, maxKeys: 1000 });
          manifests.push(...page.manifests);
          continuationToken = page.isTruncated ? page.nextContinuationToken : undefined;
        } while (continuationToken);
        return Response.json({ ok: true, bucketExists: true, createdAtMs: bucketRec.createdAtMs, manifests });
      }
      if (req.method === "POST" && url.pathname === "/_internal/revoke-key") {
        const body = (await req.json().catch(() => ({}))) as {
          keyId?: string;
          grantTag?: string;
          reason?: string;
        };
        if (!body.keyId) {
          return Response.json({ ok: false, error: "keyId required" }, { status: 400 });
        }
        const record = await manifestStore.revokeGrant(
          body.grantTag ?? "happbucket-s3",
          body.keyId,
          body.reason ?? "edge-revoked",
        );
        return Response.json({ ok: true, record });
      }
      return router(req);
    },
  });

  const shutdown = async () => {
    server.stop(true);
    await manifestStore.close().catch(() => undefined);
    await cell.closeAdmin().catch(() => undefined);
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());

  const endpoint = `http://${host.includes(":") ? `[${host}]` : host}:${server.port}`;
  console.log(
    [
      `hAppBucket ${VERSION} is serving S3 at ${endpoint}`,
      `  access key   ${credentials[0]!.accessKeyId} (+${Math.max(0, credentials.length - 1)} secondary)`,
      `  data         ${blobDriverLabel}`,
      `  index        Holochain cell via ${adminUrl} (${cell.appUrl})`,
    ].join("\n"),
  );
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === "--help" || command === "-h" || command === "help") {
    console.log(HELP);
    return;
  }
  if (command === "--version" || command === "-v") {
    console.log(VERSION);
    return;
  }
  if (command === "dev") {
    if (rest.includes("--help") || rest.includes("-h")) {
      console.log(HELP);
      return;
    }
    try {
      dev(rest);
    } catch (error) {
      fail(error instanceof Error ? error.message : String(error));
    }
    return;
  }
  if (command === "serve") {
    if (rest.includes("--help") || rest.includes("-h")) {
      console.log(HELP);
      return;
    }
    try {
      await serve(rest);
    } catch (error) {
      fail(error instanceof Error ? error.message : String(error));
    }
    return;
  }
  fail(`unknown command "${command}". Run: happbucket --help`);
}

main().catch((error) => fail(error instanceof Error ? error.message : String(error)));
