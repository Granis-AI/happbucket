import { randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import { MemoryManifestStore } from "./manifest/memory";
import { createS3Router } from "./s3/router";
import { LocalFsBlobDriver } from "./storage/local-fs";

const PORT = Number(process.env.PORT ?? "43121");
const HOST = process.env.HOST ?? "127.0.0.1";
const BLOB_DIR = resolve(process.env.HAPPBUCKET_DEV_BLOB_DIR ?? resolve(import.meta.dir, "../.tmp/dev-blobs"));

mkdirSync(BLOB_DIR, { recursive: true });

// Generate an ephemeral dev keypair unless one is supplied in the environment.
const accessKeyId = process.env.HAPPBUCKET_DEV_ACCESS_KEY ?? `hbdev_${randomBytes(6).toString("hex")}`;
const secretAccessKey = process.env.HAPPBUCKET_DEV_SECRET_KEY ?? randomBytes(24).toString("hex");
const masterKey = process.env.HAPPBUCKET_DEV_MASTER_KEY
  ? Buffer.from(process.env.HAPPBUCKET_DEV_MASTER_KEY, "hex")
  : randomBytes(32);

if (masterKey.length !== 32) {
  throw new Error("HAPPBUCKET_DEV_MASTER_KEY must be 64 hex characters (32 bytes)");
}

const manifestStore = new MemoryManifestStore();
const blobDriver = new LocalFsBlobDriver(BLOB_DIR);
const router = createS3Router({
  manifestStore,
  blobDriver,
  credentials: [{ accessKeyId, secretAccessKey, grantTag: "happbucket-s3-dev" }],
  masterKey,
});

Bun.serve({
  hostname: HOST,
  port: PORT,
  async fetch(req) {
    const url = new URL(req.url);
    if (req.method === "GET" && url.pathname === "/health") {
      return Response.json({
        ok: true,
        service: "happbucket-s3",
        mode: "local-dev",
        blobDriver: "local-fs",
        manifestStore: "memory",
      });
    }
    return router(req);
  },
});

console.log(`hAppBucket S3 local dev gateway listening at http://${HOST}:${PORT}`);
