import { createHash } from "node:crypto";
import type { BlobDriver, BlobStats } from "./driver";

export interface R2RangeOption {
  offset?: number;
  length?: number;
  suffix?: number;
}

export interface R2ObjectHeadLike {
  key: string;
  size: number;
  etag?: string;
}

export interface R2ObjectBodyLike extends R2ObjectHeadLike {
  arrayBuffer(): Promise<ArrayBuffer>;
  body?: ReadableStream<Uint8Array> | null;
}

export interface R2ListResultLike {
  objects: R2ObjectHeadLike[];
  truncated: boolean;
  cursor?: string;
}

export interface R2BucketLike {
  put(
    key: string,
    value: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string | Blob | null,
    options?: unknown,
  ): Promise<R2ObjectHeadLike | null>;
  get(key: string, options?: { range?: R2RangeOption }): Promise<R2ObjectBodyLike | null>;
  head(key: string): Promise<R2ObjectHeadLike | null>;
  delete(keys: string | string[]): Promise<void>;
  list?(options?: { prefix?: string; cursor?: string; limit?: number }): Promise<R2ListResultLike>;
}

export interface R2BlobDriverOptions {
  bucket: R2BucketLike;
  prefix?: string;
}

/**
 * Cloudflare R2 `BlobDriver` adapter supporting byte-range reads (`r2.get(key, { range })`),
 * optional key-prefix isolation, immediate blob deletion, and paginated bucket statistics.
 */
export class R2BlobDriver implements BlobDriver {
  private readonly bucket: R2BucketLike;
  private readonly prefix: string;

  constructor(options: R2BlobDriverOptions) {
    this.bucket = options.bucket;
    this.prefix = (options.prefix ?? "").replace(/^\/+|\/+$/g, "");
  }

  private blobsPrefix(): string {
    return this.prefix ? `${this.prefix}/blobs/` : "blobs/";
  }

  private objectKey(blobRef: string): string {
    const digest = createHash("sha256").update(blobRef).digest("hex");
    return `${this.blobsPrefix()}${digest}.blob`;
  }

  async put(blobRef: string, data: Uint8Array): Promise<{ blobRef: string; sizeBytes: number }> {
    const key = this.objectKey(blobRef);
    await this.bucket.put(key, data);
    return { blobRef, sizeBytes: data.byteLength };
  }

  async getRange(
    blobRef: string,
    startInclusive?: number,
    endInclusive?: number,
  ): Promise<Uint8Array> {
    const key = this.objectKey(blobRef);

    if (startInclusive === undefined && endInclusive === undefined) {
      const obj = await this.bucket.get(key);
      if (!obj) {
        throw new Error(`Blob not found in R2: ${blobRef}`);
      }
      return new Uint8Array(await obj.arrayBuffer());
    }

    const start = startInclusive ?? 0;
    if (!Number.isInteger(start) || start < 0) {
      throw new Error(`Invalid range start ${start} for blob ${blobRef}`);
    }

    if (endInclusive !== undefined) {
      if (!Number.isInteger(endInclusive) || endInclusive < start) {
        throw new Error(`Range [${start}, ${endInclusive}] invalid for blob ${blobRef}`);
      }
      const length = endInclusive - start + 1;
      const obj = await this.bucket.get(key, { range: { offset: start, length } });
      if (!obj) {
        throw new Error(`Blob not found in R2: ${blobRef}`);
      }
      if (start + length > obj.size) {
        throw new Error(`Range [${start}, ${endInclusive}] out of bounds for blob size ${obj.size}`);
      }
      const bytes = new Uint8Array(await obj.arrayBuffer());
      if (bytes.byteLength !== length) {
        throw new Error(`Short R2 range read on ${blobRef}: expected ${length}, got ${bytes.byteLength}`);
      }
      return bytes;
    }

    const meta = await this.bucket.head(key);
    if (!meta) {
      throw new Error(`Blob not found in R2: ${blobRef}`);
    }
    if (start >= meta.size) {
      throw new Error(`Range [${start}, ${meta.size - 1}] out of bounds for blob size ${meta.size}`);
    }
    const length = meta.size - start;
    const obj = await this.bucket.get(key, { range: { offset: start, length } });
    if (!obj) {
      throw new Error(`Blob not found in R2: ${blobRef}`);
    }
    return new Uint8Array(await obj.arrayBuffer());
  }

  async head(blobRef: string): Promise<{ exists: boolean; sizeBytes: number }> {
    const obj = await this.bucket.head(this.objectKey(blobRef));
    return obj ? { exists: true, sizeBytes: obj.size } : { exists: false, sizeBytes: 0 };
  }

  async delete(blobRef: string): Promise<boolean> {
    const key = this.objectKey(blobRef);
    const existing = await this.bucket.head(key);
    if (!existing) return false;
    await this.bucket.delete(key);
    return true;
  }

  async stats(): Promise<BlobStats> {
    if (!this.bucket.list) {
      return { blobCount: 0, totalBytes: 0 };
    }

    let blobCount = 0;
    let totalBytes = 0;
    let cursor: string | undefined;

    do {
      const page = await this.bucket.list({
        prefix: this.blobsPrefix(),
        cursor,
      });
      for (const obj of page.objects) {
        blobCount += 1;
        totalBytes += obj.size;
      }
      cursor = page.truncated ? page.cursor : undefined;
    } while (cursor);

    return { blobCount, totalBytes };
  }
}
