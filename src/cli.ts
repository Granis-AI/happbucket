#!/usr/bin/env bun
/**
 * `happbucket` command line.
 *
 *   happbucket dev [--port 9000] [--host 127.0.0.1] [--data ./happbucket-data]
 *
 * `dev` starts the S3 gateway on this machine for evaluation: files are sealed into encrypted chunks in
 * a local folder, and the object index and the encryption key live in memory. Every start is a clean
 * slate: nothing from an earlier run can be read, so the data folder is emptied on start.
 * Anchoring the index in a Holochain cell is the next milestone (see docs/plan.md, M2).
 *
 * Keys are read from the environment and never printed or written to disk. The same two variables
 * every S3 client already uses are accepted, so one pair of exports serves the gateway and the client.
 */
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { MemoryManifestStore } from "./manifest/memory";
import { createS3Router } from "./s3/router";
import { LocalFsBlobDriver } from "./storage/local-fs";

const VERSION = "0.1.0";

const HELP = `happbucket ${VERSION}: S3-compatible storage anchored to a Holochain cell

Usage
  happbucket dev [--port 9000] [--host 127.0.0.1] [--data ./happbucket-data]
  happbucket --help | --version

dev   Run the S3 gateway on this machine for evaluation. Files are sealed into
      4 MiB encrypted chunks in the data folder. The object index and the
      encryption key live in memory, so every start is a clean slate and the
      data folder is emptied on start.

Keys  Set an access key pair in the environment before starting:
        export AWS_ACCESS_KEY_ID="dev-$(openssl rand -hex 4)"
        export AWS_SECRET_ACCESS_KEY="$(openssl rand -hex 20)"
      The gateway reads these two variables and never prints the secret.
`;

const DEV_FLAGS = ["port", "host", "data"] as const;
type DevFlag = (typeof DEV_FLAGS)[number];
const DEV_MARKER = ".happbucket-dev";

/** Strict flag parsing: `--name value` or `--name=value`; anything unrecognised is an error. */
function parseDevFlags(args: string[]): Partial<Record<DevFlag, string>> {
  const flags: Partial<Record<DevFlag, string>> = {};
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? "";
    const match = /^--([a-z]+)(?:=(.*))?$/.exec(arg);
    const name = match?.[1];
    if (!name || !(DEV_FLAGS as readonly string[]).includes(name)) {
      throw new Error(`unknown argument "${arg}". Options: --port, --host, --data`);
    }
    let value = match?.[2];
    if (value === undefined) {
      value = args[i + 1];
      i += 1;
    }
    if (!value || value.startsWith("--")) throw new Error(`--${name} needs a value`);
    flags[name as DevFlag] = value;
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

function dev(args: string[]): void {
  const flags = parseDevFlags(args);
  const port = Number(flags.port ?? process.env.PORT ?? "9000");
  const host = flags.host ?? process.env.HOST ?? "127.0.0.1";
  const dataDir = resolve(flags.data ?? "./happbucket-data");
  if (!Number.isInteger(port) || port < 1 || port > 65535) fail(`--port must be between 1 and 65535`);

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

function main(): void {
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
  fail(`unknown command "${command}". Run: happbucket --help`);
}

main();
