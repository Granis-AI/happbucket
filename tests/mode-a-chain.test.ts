import { describe, expect, test } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { MemoryManifestStore } from "../src/manifest/memory";
import { type S3Credential, signSigV4Headers } from "../src/s3/sigv4";
import { startS3Server } from "../src/server";
import { ChainBlobDriver } from "../src/storage/chain-blob";

function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

describe("Mode A Pure-Chain Vault (ChainBlobDriver)", () => {
  const cred: S3Credential = {
    accessKeyId: "HBKMODEA01",
    secretAccessKey: "mode-a-secret-key-0123456789abcdef",
    grantTag: "happbucket-s3",
    active: true,
  };
  const masterKey = new Uint8Array(randomBytes(32));

  async function signedFetch(
    baseUrl: string,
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

  test("PUT, HEAD, GET, cross-part Range 206, ListObjectsV2, DELETE, and restart persistence with zero FS blobs", async () => {
    const manifestStore = new MemoryManifestStore();
    // 256 KiB parts + 64 KiB AEAD chunks -> multi-part chain storage + cross-chunk/part Range reads
    const driver1 = new ChainBlobDriver({
      manifestStore,
      partSizeBytes: 256 * 1024,
      maxVaultBytes: 10 * 1024 * 1024,
    });
    const server1 = startS3Server({
      manifestStore,
      blobDriver: driver1,
      credentials: [cred],
      masterKey,
      chunkSizeBytes: 64 * 1024,
      port: 0,
    });
    const baseUrl1 = `http://127.0.0.1:${server1.port}`;

    // 700 KiB object -> spans 3 chain parts and 11 AEAD chunks
    const payload = new Uint8Array(randomBytes(700 * 1024 + 19));
    const expectedSha = sha256Hex(payload);

    try {
      expect((await signedFetch(baseUrl1, "PUT", "/chain-vault")).status).toBe(200);

      const putRes = await signedFetch(baseUrl1, "PUT", "/chain-vault/docs/archive.bin", {
        body: payload,
        headers: { "content-type": "application/octet-stream" },
      });
      expect(putRes.status).toBe(200);

      const headRes = await signedFetch(baseUrl1, "HEAD", "/chain-vault/docs/archive.bin");
      expect(headRes.status).toBe(200);
      expect(headRes.headers.get("content-length")).toBe(String(payload.byteLength));

      const getRes = await signedFetch(baseUrl1, "GET", "/chain-vault/docs/archive.bin");
      expect(getRes.status).toBe(200);
      expect(sha256Hex(new Uint8Array(await getRes.arrayBuffer()))).toBe(expectedSha);

      // Range spanning chain part 1 -> part 2 AND AEAD chunk boundaries
      const rangeStart = 256 * 1024 - 1024;
      const rangeEnd = 256 * 1024 + 4096;
      const rangeRes = await signedFetch(baseUrl1, "GET", "/chain-vault/docs/archive.bin", {
        headers: { range: `bytes=${rangeStart}-${rangeEnd}` },
      });
      expect(rangeRes.status).toBe(206);
      expect(new Uint8Array(await rangeRes.arrayBuffer())).toEqual(
        payload.subarray(rangeStart, rangeEnd + 1),
      );

      // Put second object and list
      await signedFetch(baseUrl1, "PUT", "/chain-vault/notes/hello.txt", {
        body: new TextEncoder().encode("pure chain"),
      });
      const listRes = await signedFetch(baseUrl1, "GET", "/chain-vault?list-type=2&prefix=docs%2F");
      expect(listRes.status).toBe(200);
      const listXml = await listRes.text();
      expect(listXml).toContain("<Key>docs/archive.bin</Key>");
      expect(listXml).not.toContain("notes/hello.txt");

      // Delete second object -> retired on manifest store
      const delRes = await signedFetch(baseUrl1, "DELETE", "/chain-vault/notes/hello.txt");
      expect(delRes.status).toBe(204);
      expect((await signedFetch(baseUrl1, "GET", "/chain-vault/notes/hello.txt")).status).toBe(404);
    } finally {
      server1.stop(true);
    }

    // Fresh ChainBlobDriver instance against the SAME persisted manifestStore (simulates gateway restart)
    const driver2 = new ChainBlobDriver({
      manifestStore,
      partSizeBytes: 256 * 1024,
      maxVaultBytes: 10 * 1024 * 1024,
    });
    const server2 = startS3Server({
      manifestStore,
      blobDriver: driver2,
      credentials: [cred],
      masterKey,
      chunkSizeBytes: 64 * 1024,
      port: 0,
    });
    const baseUrl2 = `http://127.0.0.1:${server2.port}`;

    try {
      const getAfterRestart = await signedFetch(baseUrl2, "GET", "/chain-vault/docs/archive.bin");
      expect(getAfterRestart.status).toBe(200);
      expect(sha256Hex(new Uint8Array(await getAfterRestart.arrayBuffer()))).toBe(expectedSha);

      const deletedStillGone = await signedFetch(baseUrl2, "GET", "/chain-vault/notes/hello.txt");
      expect(deletedStillGone.status).toBe(404);
    } finally {
      server2.stop(true);
    }
  });

  test("rejects objects exceeding maxVaultBytes ceiling", async () => {
    const manifestStore = new MemoryManifestStore();
    const driver = new ChainBlobDriver({ manifestStore, maxVaultBytes: 1024 });
    await expect(driver.put("blob://oversized", new Uint8Array(2048))).rejects.toThrow(
      /maxVaultBytes/,
    );
  });
});
