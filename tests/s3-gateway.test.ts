import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { HolochainManifestStore, type ZomeCaller } from "../src/manifest/holochain";
import { MemoryManifestStore } from "../src/manifest/memory";
import { createSignedReadUrl, type S3Credential, signSigV4Headers } from "../src/s3/sigv4";
import { startS3Server } from "../src/server";
import { LocalFsBlobDriver } from "../src/storage/local-fs";

describe("hAppBucket Live HTTP S3 Gateway", () => {
  let tmpDir: string;
  let manifestStore: MemoryManifestStore;
  let blobDriver: LocalFsBlobDriver;
  let server: ReturnType<typeof startS3Server>;
  let baseUrl: string;

  const cred: S3Credential = {
    accessKeyId: "HBKTESTACCESS",
    secretAccessKey: "happbucket-test-secret-key-0123456789abcdef",
    grantTag: "happbucket-s3",
    active: true,
  };
  const masterKey = new Uint8Array(randomBytes(32));

  async function signedFetch(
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

  beforeAll(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "happbucket-test-"));
    manifestStore = new MemoryManifestStore();
    blobDriver = new LocalFsBlobDriver(tmpDir);
    server = startS3Server({
      manifestStore,
      blobDriver,
      credentials: [cred],
      masterKey,
      chunkSizeBytes: 64 * 1024, // 64 KiB chunks for fast multi-chunk range & multipart proofs
      port: 0,
    });
    baseUrl = `http://127.0.0.1:${server.port}`;
  });

  afterAll(() => {
    server.stop(true);
    rmSync(tmpDir, { recursive: true, force: true });
  });

  test("rejects unsigned or tampered SigV4 requests with 403", async () => {
    const unauth = await fetch(`${baseUrl}/test-bucket`);
    expect(unauth.status).toBe(403);

    const url = new URL(`${baseUrl}/test-bucket`);
    const headers = signSigV4Headers({
      method: "PUT",
      url,
      accessKeyId: cred.accessKeyId,
      secretAccessKey: "wrong-secret",
    });
    const badSig = await fetch(url.toString(), { method: "PUT", headers });
    expect(badSig.status).toBe(403);
    const body = await badSig.text();
    expect(body).toContain("<Code>SignatureDoesNotMatch</Code>");
  });

  test("PUT bucket, PUT object, HEAD, full GET, cross-chunk Range 206, and DELETE reclaims 100% disk bytes", async () => {
    const createRes = await signedFetch("PUT", "/alpha-bucket");
    expect(createRes.status).toBe(200);
    expect((await signedFetch("HEAD", "/alpha-bucket")).status).toBe(200);

    // 220 KiB object -> spans 4 chunks at 64 KiB chunk size
    const payload = new Uint8Array(randomBytes(220 * 1024));
    const putRes = await signedFetch("PUT", "/alpha-bucket/data/archive.bin", {
      body: payload,
      headers: { "content-type": "application/octet-stream" },
    });
    expect(putRes.status).toBe(200);
    expect(putRes.headers.get("etag")).toBeTruthy();

    const headRes = await signedFetch("HEAD", "/alpha-bucket/data/archive.bin");
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get("content-length")).toBe(String(payload.byteLength));
    expect(headRes.headers.get("accept-ranges")).toBe("bytes");

    const getRes = await signedFetch("GET", "/alpha-bucket/data/archive.bin");
    expect(getRes.status).toBe(200);
    expect(new Uint8Array(await getRes.arrayBuffer())).toEqual(payload);

    // Cross-chunk range spanning chunk 1 -> chunk 2
    const rangeStart = 64 * 1024 - 500;
    const rangeEnd = 2 * 64 * 1024 + 900;
    const rangeRes = await signedFetch("GET", "/alpha-bucket/data/archive.bin", {
      headers: { range: `bytes=${rangeStart}-${rangeEnd}` },
    });
    expect(rangeRes.status).toBe(206);
    expect(rangeRes.headers.get("content-range")).toBe(
      `bytes ${rangeStart}-${rangeEnd}/${payload.byteLength}`,
    );
    expect(new Uint8Array(await rangeRes.arrayBuffer())).toEqual(
      payload.subarray(rangeStart, rangeEnd + 1),
    );

    // Unsatisfiable range -> 416
    const badRangeRes = await signedFetch("GET", "/alpha-bucket/data/archive.bin", {
      headers: { range: `bytes=${payload.byteLength + 10}-${payload.byteLength + 20}` },
    });
    expect(badRangeRes.status).toBe(416);

    const statsBeforeDelete = await blobDriver.stats();
    expect(statsBeforeDelete.blobCount).toBe(1);
    expect(statsBeforeDelete.totalBytes).toBeGreaterThan(payload.byteLength);

    const delRes = await signedFetch("DELETE", "/alpha-bucket/data/archive.bin");
    expect(delRes.status).toBe(204);

    // Proves immediate byte reclamation on disk
    const statsAfterDelete = await blobDriver.stats();
    expect(statsAfterDelete.blobCount).toBe(0);
    expect(statsAfterDelete.totalBytes).toBe(0);

    const getMissing = await signedFetch("GET", "/alpha-bucket/data/archive.bin");
    expect(getMissing.status).toBe(404);
  });

  test("ListObjectsV2 supports prefix, delimiter CommonPrefixes, and continuation-token pagination", async () => {
    await signedFetch("PUT", "/list-bucket");
    for (const key of [
      "docs/2026/a.txt",
      "docs/2026/b.txt",
      "docs/2025/c.txt",
      "images/logo.png",
      "readme.md",
    ]) {
      const r = await signedFetch("PUT", `/list-bucket/${key}`, {
        body: new TextEncoder().encode(key),
      });
      expect(r.status).toBe(200);
    }

    // Root delimiter="/" max-keys=2 -> page 1: ["docs/", "images/"], truncated
    const p1 = await signedFetch("GET", "/list-bucket?list-type=2&delimiter=%2F&max-keys=2");
    expect(p1.status).toBe(200);
    const xml1 = await p1.text();
    expect(xml1).toContain("<IsTruncated>true</IsTruncated>");
    expect(xml1).toContain("<Prefix>docs/</Prefix>");
    expect(xml1).toContain("<Prefix>images/</Prefix>");
    const tokenMatch = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(xml1);
    expect(tokenMatch).toBeTruthy();

    // Page 2 -> readme.md, not truncated
    const p2 = await signedFetch(
      "GET",
      `/list-bucket?list-type=2&delimiter=%2F&max-keys=2&continuation-token=${encodeURIComponent(tokenMatch![1])}`,
    );
    expect(p2.status).toBe(200);
    const xml2 = await p2.text();
    expect(xml2).toContain("<IsTruncated>false</IsTruncated>");
    expect(xml2).toContain("<Key>readme.md</Key>");

    // Multi-object POST ?delete cleans up all objects and reclaims disk
    const delXml = [
      "<Delete>",
      "<Object><Key>docs/2026/a.txt</Key></Object>",
      "<Object><Key>docs/2026/b.txt</Key></Object>",
      "<Object><Key>docs/2025/c.txt</Key></Object>",
      "<Object><Key>images/logo.png</Key></Object>",
      "<Object><Key>readme.md</Key></Object>",
      "</Delete>",
    ].join("");
    const multiDel = await signedFetch("POST", "/list-bucket?delete", {
      body: new TextEncoder().encode(delXml),
    });
    expect(multiDel.status).toBe(200);
    expect((await blobDriver.stats()).totalBytes).toBe(0);
  });

  test("10+ MiB Multipart upload + Range read + presigned URL + instant revocation 403", async () => {
    await signedFetch("PUT", "/mp-bucket");

    const initRes = await signedFetch("POST", "/mp-bucket/large/model.bin?uploads", {
      headers: { "content-type": "application/octet-stream" },
    });
    expect(initRes.status).toBe(200);
    const initXml = await initRes.text();
    const uploadId = /<UploadId>([^<]+)<\/UploadId>/.exec(initXml)![1];

    // 3 parts totaling 10.5 MiB (5 MiB + 5 MiB + 0.5 MiB)
    const part1 = new Uint8Array(randomBytes(5 * 1024 * 1024));
    const part2 = new Uint8Array(randomBytes(5 * 1024 * 1024));
    const part3 = new Uint8Array(randomBytes(512 * 1024));
    const fullExpected = new Uint8Array(part1.byteLength + part2.byteLength + part3.byteLength);
    fullExpected.set(part1, 0);
    fullExpected.set(part2, part1.byteLength);
    fullExpected.set(part3, part1.byteLength + part2.byteLength);

    const etags: string[] = [];
    for (const [idx, data] of [part1, part2, part3].entries()) {
      const partNo = idx + 1;
      const upRes = await signedFetch(
        "PUT",
        `/mp-bucket/large/model.bin?partNumber=${partNo}&uploadId=${encodeURIComponent(uploadId)}`,
        { body: data },
      );
      expect(upRes.status).toBe(200);
      etags.push(upRes.headers.get("etag")!);
    }

    const completeBody = [
      "<CompleteMultipartUpload>",
      ...etags.map(
        (etag, idx) => `<Part><PartNumber>${idx + 1}</PartNumber><ETag>${etag}</ETag></Part>`,
      ),
      "</CompleteMultipartUpload>",
    ].join("");
    const compRes = await signedFetch(
      "POST",
      `/mp-bucket/large/model.bin?uploadId=${encodeURIComponent(uploadId)}`,
      { body: new TextEncoder().encode(completeBody) },
    );
    expect(compRes.status).toBe(200);
    const compXml = await compRes.text();
    expect(compXml).toContain("<Bucket>mp-bucket</Bucket>");
    expect(compXml).toContain("-3&quot;");

    // Verify presigned read URL works before revocation
    const presigned = createSignedReadUrl({
      baseUrl,
      bucket: "mp-bucket",
      key: "large/model.bin",
      accessKeyId: cred.accessKeyId,
      secretAccessKey: cred.secretAccessKey,
      expiresInSeconds: 300,
    });
    const preRes = await fetch(presigned);
    expect(preRes.status).toBe(200);
    expect(new Uint8Array(await preRes.arrayBuffer())).toEqual(fullExpected);

    // Cross-chunk range read on the 10.5 MiB object via presigned URL
    const rangeStart = 5 * 1024 * 1024 - 1024;
    const rangeEnd = 5 * 1024 * 1024 + 2048;
    const preRange = await fetch(presigned, {
      headers: { range: `bytes=${rangeStart}-${rangeEnd}` },
    });
    expect(preRange.status).toBe(206);
    expect(new Uint8Array(await preRange.arrayBuffer())).toEqual(
      fullExpected.subarray(rangeStart, rangeEnd + 1),
    );

    // Revoke grant -> presigned URL and header auth fail immediately with 403
    await manifestStore.revokeGrant("happbucket-s3", cred.accessKeyId, "operator cut");
    const revokedPreRes = await fetch(presigned);
    expect(revokedPreRes.status).toBe(403);
    expect(await revokedPreRes.text()).toContain("<Code>AccessDenied</Code>");

    const revokedHead = await signedFetch("HEAD", "/mp-bucket/large/model.bin");
    expect(revokedHead.status).toBe(403);
  });

  test("HolochainManifestStore maps all zome calls cleanly", async () => {
    const calls: Array<{ fnName: string; payload: unknown }> = [];
    const mockCaller: ZomeCaller = {
      async callZome<T>(fnName: string, payload: unknown): Promise<T> {
        calls.push({ fnName, payload });
        if (fnName === "create_bucket") {
          return {
            bucket: "hc-vault",
            created_at_ms: 1700000000000,
            versioning: "Disabled",
            default_retention_days: null,
          } as T;
        }
        if (fnName === "is_grant_revoked") return false as T;
        if (fnName === "revoke_grant") {
          return {
            grant_tag: "happbucket-s3",
            key_id: "K1",
            revoked_at_ms: 1700000000001,
            reason: "rotated",
          } as T;
        }
        return null as T;
      },
      async close() {},
    };

    const hcStore = new HolochainManifestStore(mockCaller);
    const bucket = await hcStore.createBucket("hc-vault");
    expect(bucket.bucket).toBe("hc-vault");
    expect(await hcStore.isGrantRevoked({ keyId: "K1" })).toBe(false);
    await hcStore.revokeGrant("happbucket-s3", "K1", "rotated");
    // Instant local cache hit after revokeGrant
    expect(await hcStore.isGrantRevoked({ keyId: "K1" })).toBe(true);
    expect(calls.map((c) => c.fnName)).toEqual([
      "create_bucket",
      "is_grant_revoked",
      "revoke_grant",
    ]);
  });

  test("HolochainManifestStore serializes concurrent source-chain write zome calls", async () => {
    let activeWrites = 0;
    let maxConcurrentWrites = 0;
    const mockCaller: ZomeCaller = {
      async callZome<T>(fnName: string, payload: unknown): Promise<T> {
        activeWrites += 1;
        maxConcurrentWrites = Math.max(maxConcurrentWrites, activeWrites);
        await Bun.sleep(10);
        activeWrites -= 1;
        if (fnName === "put_manifest") {
          const p = payload as Record<string, unknown>;
          return { ...p, anchor: "a", action: new Uint8Array(36) } as T;
        }
        return { sha256: "a".repeat(64), size_bytes: 4 } as T;
      },
      async close() {},
    };

    const hcStore = new HolochainManifestStore(mockCaller);
    await Promise.all([
      hcStore.putManifest({
        bucket: "b1",
        key: "k1",
        versionId: "v1",
        etag: '"e1"',
        sizeBytes: 4,
        plaintextSha256: "a".repeat(64),
        blake3Root: "b".repeat(64),
        contentType: "text/plain",
        blobRef: "blob://1",
        chunkSizeBytes: 65536,
        wrappedDek: "v1:a:b",
        createdAtMs: 1700000000000,
      }),
      hcStore.putManifest({
        bucket: "b1",
        key: "k2",
        versionId: "v2",
        etag: '"e2"',
        sizeBytes: 4,
        plaintextSha256: "a".repeat(64),
        blake3Root: "b".repeat(64),
        contentType: "text/plain",
        blobRef: "blob://2",
        chunkSizeBytes: 65536,
        wrappedDek: "v1:a:b",
        createdAtMs: 1700000000001,
      }),
      hcStore.putPart({
        bucket: "chain-blobs",
        key: "a".repeat(64),
        uploadId: "up1",
        partNumber: 1,
        data: new Uint8Array([1, 2, 3, 4]),
        sha256: "a".repeat(64),
      }),
    ]);

    expect(maxConcurrentWrites).toBe(1);
  });
});
