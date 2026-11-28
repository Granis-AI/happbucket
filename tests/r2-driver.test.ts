import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import {
  CHUNK_OVERHEAD_BYTES,
  HEADER_BYTES,
  openChunkedRange,
  sealChunkedObject,
} from "../src/crypto/chunked-aead";
import {
  R2BlobDriver,
  type R2BucketLike,
  type R2ListResultLike,
  type R2ObjectBodyLike,
  type R2ObjectHeadLike,
  type R2RangeOption,
} from "../src/storage/r2";

class MockR2Bucket implements R2BucketLike {
  readonly store = new Map<string, Uint8Array>();
  readonly rangeCalls: Array<{ key: string; range?: R2RangeOption }> = [];

  async put(key: string, value: ArrayBuffer | ArrayBufferView | string | Blob | null): Promise<R2ObjectHeadLike> {
    let bytes: Uint8Array;
    if (value === null) {
      bytes = new Uint8Array(0);
    } else if (typeof value === "string") {
      bytes = new TextEncoder().encode(value);
    } else if (value instanceof ArrayBuffer) {
      bytes = new Uint8Array(value.slice(0));
    } else if (ArrayBuffer.isView(value)) {
      bytes = new Uint8Array(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
    } else {
      bytes = new Uint8Array(await value.arrayBuffer());
    }
    this.store.set(key, bytes);
    return { key, size: bytes.byteLength, etag: `"mock-${bytes.byteLength}"` };
  }

  async get(key: string, options?: { range?: R2RangeOption }): Promise<R2ObjectBodyLike | null> {
    this.rangeCalls.push({ key, range: options?.range });
    const full = this.store.get(key);
    if (!full) return null;

    let slice = full;
    if (options?.range) {
      const offset = options.range.offset ?? 0;
      const end =
        options.range.length !== undefined
          ? Math.min(full.byteLength, offset + options.range.length)
          : full.byteLength;
      slice = full.subarray(offset, end);
    }
    const copy = new Uint8Array(slice);
    return {
      key,
      size: full.byteLength,
      etag: `"mock-${full.byteLength}"`,
      async arrayBuffer() {
        return copy.buffer.slice(copy.byteOffset, copy.byteOffset + copy.byteLength);
      },
    };
  }

  async head(key: string): Promise<R2ObjectHeadLike | null> {
    const full = this.store.get(key);
    if (!full) return null;
    return { key, size: full.byteLength, etag: `"mock-${full.byteLength}"` };
  }

  async delete(keys: string | string[]): Promise<void> {
    for (const k of Array.isArray(keys) ? keys : [keys]) {
      this.store.delete(k);
    }
  }

  async list(options?: { prefix?: string; cursor?: string; limit?: number }): Promise<R2ListResultLike> {
    const prefix = options?.prefix ?? "";
    const matching = Array.from(this.store.entries())
      .filter(([k]) => k.startsWith(prefix))
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const startIdx = options?.cursor ? Number(options.cursor) : 0;
    const limit = options?.limit ?? 2;
    const slice = matching.slice(startIdx, startIdx + limit);
    const nextIdx = startIdx + slice.length;
    const truncated = nextIdx < matching.length;
    return {
      objects: slice.map(([key, bytes]) => ({ key, size: bytes.byteLength })),
      truncated,
      cursor: truncated ? String(nextIdx) : undefined,
    };
  }
}

describe("R2BlobDriver", () => {
  test("roundtrips PUT, head, full getRange, partial getRange, and DELETE", async () => {
    const bucket = new MockR2Bucket();
    const driver = new R2BlobDriver({ bucket });
    const data = new Uint8Array(randomBytes(64 * 1024));

    const putRes = await driver.put("blob://obj-1", data);
    expect(putRes).toEqual({ blobRef: "blob://obj-1", sizeBytes: data.byteLength });

    expect(await driver.head("blob://obj-1")).toEqual({ exists: true, sizeBytes: data.byteLength });
    expect(await driver.getRange("blob://obj-1")).toEqual(data);
    expect(await driver.getRange("blob://obj-1", 100, 999)).toEqual(data.subarray(100, 1000));
    expect(await driver.getRange("blob://obj-1", 65000)).toEqual(data.subarray(65000));

    await expect(driver.getRange("blob://obj-1", 65000, 70000)).rejects.toThrow();

    expect(await driver.stats()).toEqual({ blobCount: 1, totalBytes: data.byteLength });
    expect(await driver.delete("blob://obj-1")).toBe(true);
    expect(await driver.delete("blob://obj-1")).toBe(false);
    expect(await driver.head("blob://obj-1")).toEqual({ exists: false, sizeBytes: 0 });
    expect(await driver.stats()).toEqual({ blobCount: 0, totalBytes: 0 });
  });

  test("openChunkedRange fetches ONLY header + intersecting chunk slices over R2 range requests", async () => {
    const bucket = new MockR2Bucket();
    const driver = new R2BlobDriver({ bucket, prefix: "tenant-a" });
    const chunkSize = 4096;
    const plaintext = new Uint8Array(randomBytes(chunkSize * 8 + 123));
    const dek = new Uint8Array(randomBytes(32));
    const sealed = sealChunkedObject(plaintext, dek, { chunkSizeBytes: chunkSize });

    await driver.put("blob://chunked-1", sealed.ciphertext);
    bucket.rangeCalls.length = 0;

    // Span chunk 2 -> chunk 3
    const rangeStart = 2 * chunkSize + 3000;
    const rangeEnd = 3 * chunkSize + 500;
    const decrypted = await openChunkedRange(
      (s, e) => driver.getRange("blob://chunked-1", s, e),
      dek,
      rangeStart,
      rangeEnd,
    );

    expect(decrypted).toEqual(plaintext.subarray(rangeStart, rangeEnd + 1));
    expect(bucket.rangeCalls.length).toBe(2);
    expect(bucket.rangeCalls[0]?.range).toEqual({ offset: 0, length: HEADER_BYTES });
    expect(bucket.rangeCalls[1]?.range).toEqual({
      offset: HEADER_BYTES + 2 * (chunkSize + CHUNK_OVERHEAD_BYTES),
      length: 2 * (chunkSize + CHUNK_OVERHEAD_BYTES),
    });
  });

  test("prefix isolation prevents cross-prefix reads and stats pollution", async () => {
    const bucket = new MockR2Bucket();
    const driverA = new R2BlobDriver({ bucket, prefix: "/vault-a/" });
    const driverB = new R2BlobDriver({ bucket, prefix: "vault-b" });

    const dataA = new Uint8Array([1, 2, 3, 4]);
    const dataB1 = new Uint8Array([5, 6]);
    const dataB2 = new Uint8Array([7, 8, 9]);

    await driverA.put("blob://shared-ref", dataA);
    await driverB.put("blob://shared-ref", dataB1);
    await driverB.put("blob://second-ref", dataB2);

    expect(await driverA.getRange("blob://shared-ref")).toEqual(dataA);
    expect(await driverB.getRange("blob://shared-ref")).toEqual(dataB1);
    expect(await driverA.stats()).toEqual({ blobCount: 1, totalBytes: 4 });
    expect(await driverB.stats()).toEqual({ blobCount: 2, totalBytes: 5 });

    await driverA.delete("blob://shared-ref");
    expect(await driverA.head("blob://shared-ref")).toEqual({ exists: false, sizeBytes: 0 });
    expect(await driverB.head("blob://shared-ref")).toEqual({ exists: true, sizeBytes: 2 });
  });
});
