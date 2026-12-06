import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  HappBucketObjectStore,
  ObjectIntegrityError,
  ObjectNotFoundError,
  ObjectStoreUnavailableError,
  ObjectTooLargeError,
  sha256ContentHash,
  tenantContentObjectKey,
  TenantObjectBoundaryError,
} from "../src/index";
import { MemoryManifestStore } from "../src/manifest/memory";
import type { S3Credential } from "../src/s3/sigv4";
import { createS3Router } from "../src/s3/router";
import { LocalFsBlobDriver } from "../src/storage/local-fs";

describe("HappBucketObjectStore Client Adapter (M4)", () => {
  let tmpDir: string;
  let server: ReturnType<typeof Bun.serve>;
  let baseUrl: string;

  const cred: S3Credential = {
    accessKeyId: "HBKCLIENT01",
    secretAccessKey: "client-secret-key-0123456789abcdef",
    grantTag: "happbucket-s3",
    active: true,
  };

  beforeAll(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "happbucket-client-"));
    const router = createS3Router({
      manifestStore: new MemoryManifestStore(),
      blobDriver: new LocalFsBlobDriver(tmpDir),
      credentials: [cred],
      masterKey: new Uint8Array(randomBytes(32)),
      chunkSizeBytes: 64 * 1024,
    });
    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const url = new URL(req.url);
        if (req.method === "GET" && url.pathname === "/health") {
          return Response.json({
            ok: true,
            service: "happbucket",
            mode: "serve",
            blobDriver: "local-fs",
            manifestStore: "holochain",
          });
        }
        return router(req);
      },
    });
    baseUrl = `http://127.0.0.1:${server.port}`;
  });

  afterAll(() => {
    server.stop(true);
    rmSync(tmpDir, { recursive: true, force: true });
  });

  function makeClient(overrides: Partial<ConstructorParameters<typeof HappBucketObjectStore>[0]> = {}) {
    return new HappBucketObjectStore({
      endpoint: baseUrl,
      bucket: "client-vault",
      accessKeyId: cred.accessKeyId,
      secretAccessKey: cred.secretAccessKey,
      ...overrides,
    });
  }

  test("health() succeeds on live endpoint and throws ObjectStoreUnavailableError when unreachable", async () => {
    const client = makeClient();
    const h = await client.health();
    expect(h.ok).toBe(true);
    expect(h.manifestStore).toBe("holochain");

    const dead = makeClient({ endpoint: "http://127.0.0.1:1" });
    await expect(dead.health()).rejects.toBeInstanceOf(ObjectStoreUnavailableError);
  });

  test("content-addressed tenant put, head, get, getRange, getStream, list, presignGet, and delete", async () => {
    const client = makeClient();
    const payload = new Uint8Array(randomBytes(180 * 1024 + 13));
    const expectedHash = sha256ContentHash(payload);

    const desc = await client.put({
      tenantId: "tenant-alpha",
      bytes: payload,
      contentType: "application/octet-stream",
      createdAt: "2026-11-28T12:00:00.000Z",
    });

    expect(desc.key).toBe(tenantContentObjectKey("tenant-alpha", expectedHash));
    expect(desc.contentHash).toBe(expectedHash);
    expect(desc.sizeBytes).toBe(payload.byteLength);
    expect(desc.etag).toBeTruthy();

    const head = await client.head({ tenantId: "tenant-alpha", key: desc.key });
    expect(head).not.toBeNull();
    expect(head!.sizeBytes).toBe(payload.byteLength);

    const full = await client.get({
      tenantId: "tenant-alpha",
      key: desc.key,
      expectedContentHash: expectedHash,
    });
    expect(full).toEqual(payload);

    const range = await client.getRange({
      tenantId: "tenant-alpha",
      key: desc.key,
      start: 64 * 1024 - 100,
      end: 2 * 64 * 1024 + 50,
    });
    expect(range).toEqual(payload.subarray(64 * 1024 - 100, 2 * 64 * 1024 + 51));

    const stream = await client.getStream({ tenantId: "tenant-alpha", key: desc.key });
    const streamedBytes = new Uint8Array(await new Response(stream).arrayBuffer());
    expect(streamedBytes).toEqual(payload);

    const listed = await client.list({ tenantId: "tenant-alpha" });
    expect(listed.map((d) => d.key)).toContain(desc.key);

    const signedUrl = await client.presignGet({
      tenantId: "tenant-alpha",
      key: desc.key,
      expiresInSeconds: 120,
    });
    const preRes = await fetch(signedUrl);
    expect(preRes.status).toBe(200);
    expect(new Uint8Array(await preRes.arrayBuffer())).toEqual(payload);

    await client.delete({ tenantId: "tenant-alpha", key: desc.key });
    expect(await client.head({ tenantId: "tenant-alpha", key: desc.key })).toBeNull();
    await expect(client.get({ tenantId: "tenant-alpha", key: desc.key })).rejects.toBeInstanceOf(
      ObjectNotFoundError,
    );
  });

  test("enforces tenant boundaries, maxObjectBytes, and expectedContentHash integrity", async () => {
    const client = makeClient({ maxObjectBytes: 1024 });
    await expect(
      client.put({
        tenantId: "tenant-a",
        bytes: new Uint8Array(2048),
        contentType: "application/octet-stream",
      }),
    ).rejects.toBeInstanceOf(ObjectTooLargeError);

    const smallClient = makeClient();
    const desc = await smallClient.put({
      tenantId: "tenant-a",
      bytes: new TextEncoder().encode("sealed"),
      contentType: "text/plain",
    });

    await expect(
      smallClient.get({ tenantId: "tenant-b", key: desc.key }),
    ).rejects.toBeInstanceOf(TenantObjectBoundaryError);

    await expect(
      smallClient.get({
        tenantId: "tenant-a",
        key: desc.key,
        expectedContentHash: "0".repeat(64),
      }),
    ).rejects.toBeInstanceOf(ObjectIntegrityError);
  });

  test("direct key mode supports automatic multipart upload (>16 MiB default) and paginated list()", async () => {
    const client = makeClient();

    const big = new Uint8Array(randomBytes(17 * 1024 * 1024 + 137));
    const desc = await client.put({
      key: "backups/big-artifact.bin",
      bytes: big,
      contentType: "application/octet-stream",
    });
    expect(desc.etag).toContain("-3");
    expect(desc.sizeBytes).toBe(big.byteLength);

    const downloaded = await client.get({ key: "backups/big-artifact.bin" });
    expect(downloaded).toEqual(big);

    const boundaryRange = await client.getRange({
      key: "backups/big-artifact.bin",
      start: 8 * 1024 * 1024 - 128,
      end: 8 * 1024 * 1024 + 255,
    });
    expect(boundaryRange).toEqual(big.subarray(8 * 1024 * 1024 - 128, 8 * 1024 * 1024 + 256));

    await client.delete({ key: "backups/big-artifact.bin" });
    expect(await client.head({ key: "backups/big-artifact.bin" })).toBeNull();

    for (const k of ["paged/1.txt", "paged/2.txt", "paged/3.txt"]) {
      await client.put({ key: k, bytes: new TextEncoder().encode(k) });
    }
    const items = await client.list({ prefix: "paged/", maxKeys: 1 });
    expect(items.map((i) => i.key)).toEqual(["paged/1.txt", "paged/2.txt", "paged/3.txt"]);
  });
});
