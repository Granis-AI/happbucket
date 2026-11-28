import { createHash, createHmac } from "node:crypto";
import type {
  R2BucketLike,
  R2ListResultLike,
  R2ObjectBodyLike,
  R2ObjectHeadLike,
  R2RangeOption,
} from "./r2";

export interface R2S3BucketOptions {
  endpoint: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  region?: string;
}

const MULTIPART_THRESHOLD_BYTES = 16 * 1024 * 1024;
const PART_SIZE_BYTES = 8 * 1024 * 1024;
const MULTIPART_CONCURRENCY = 4;

function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac("sha256", key).update(data, "utf8").digest();
}

function encodeS3UriSegment(seg: string): string {
  return encodeURIComponent(seg).replace(
    /[!'()*]/gu,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function escapeXml(value: string): string {
  return value.replace(/&/gu, "&amp;").replace(/</gu, "&lt;").replace(/>/gu, "&gt;");
}

function unescapeXml(value: string): string {
  return value
    .replace(/&lt;/gu, "<")
    .replace(/&gt;/gu, ">")
    .replace(/&quot;/gu, '"')
    .replace(/&apos;/gu, "'")
    .replace(/&amp;/gu, "&");
}

function toUint8Array(
  value: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string | Blob | null,
): Promise<Uint8Array> {
  if (value === null) return Promise.resolve(new Uint8Array(0));
  if (typeof value === "string") return Promise.resolve(new TextEncoder().encode(value));
  if (value instanceof ArrayBuffer) return Promise.resolve(new Uint8Array(value));
  if (ArrayBuffer.isView(value)) {
    return Promise.resolve(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
  }
  if (value instanceof Blob) {
    return value.arrayBuffer().then((buf) => new Uint8Array(buf));
  }
  return new Response(value).arrayBuffer().then((buf) => new Uint8Array(buf));
}

function parseContentRangeTotal(header: string | null, fallbackSize: number): number {
  if (!header) return fallbackSize;
  const m = /\/(\d+)$/u.exec(header.trim());
  if (!m) return fallbackSize;
  const parsed = Number(m[1]);
  return Number.isFinite(parsed) ? parsed : fallbackSize;
}

/**
 * S3-API-backed `R2BucketLike` implementation for container/Node/Bun runtimes talking to Cloudflare R2.
 */
export class R2S3Bucket implements R2BucketLike {
  private readonly endpoint: string;
  private readonly bucket: string;
  private readonly accessKeyId: string;
  private readonly secretAccessKey: string;
  private readonly region: string;

  constructor(options: R2S3BucketOptions) {
    this.endpoint = options.endpoint.replace(/\/+$/u, "");
    this.bucket = options.bucket.replace(/^\/+|\/+$/gu, "");
    this.accessKeyId = options.accessKeyId;
    this.secretAccessKey = options.secretAccessKey;
    this.region = options.region ?? "auto";
    if (!this.endpoint || !this.bucket || !this.accessKeyId || !this.secretAccessKey) {
      throw new Error("R2S3Bucket requires endpoint, bucket, accessKeyId, and secretAccessKey");
    }
  }

  private async s3Request(
    method: string,
    key: string | null,
    options: {
      query?: Array<[string, string]>;
      headers?: Record<string, string>;
      body?: Uint8Array | string;
      contentType?: string;
      retries?: number;
    } = {},
  ): Promise<Response> {
    const cleanKey = key ? key.replace(/^\/+/u, "") : "";
    const encodedKey = cleanKey ? cleanKey.split("/").map(encodeS3UriSegment).join("/") : "";
    const canonicalUri = encodedKey ? `/${this.bucket}/${encodedKey}` : `/${this.bucket}`;
    const parsed = new URL(this.endpoint);
    const host = parsed.host;

    const queryPairs = [...(options.query ?? [])].map(
      ([k, v]) => [encodeS3UriSegment(k), encodeS3UriSegment(v)] as const,
    );
    queryPairs.sort((a, b) =>
      a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1,
    );
    const canonicalQuery = queryPairs.map(([k, v]) => `${k}=${v}`).join("&");
    const url = `${parsed.protocol}//${host}${canonicalUri}${canonicalQuery ? `?${canonicalQuery}` : ""}`;

    const bodyBytes =
      options.body === undefined
        ? new Uint8Array(0)
        : typeof options.body === "string"
          ? new TextEncoder().encode(options.body)
          : options.body;
    const payloadHash = sha256Hex(bodyBytes);
    const maxAttempts = options.retries ?? 3;

    let lastErr: unknown;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const amzDate = new Date().toISOString().replace(/[-:]/gu, "").replace(/\.\d{3}Z$/u, "Z");
      const dateStamp = amzDate.slice(0, 8);

      const signHeaders: Record<string, string> = {
        host,
        "x-amz-content-sha256": payloadHash,
        "x-amz-date": amzDate,
      };
      if (options.contentType) signHeaders["content-type"] = options.contentType;
      for (const [k, v] of Object.entries(options.headers ?? {})) {
        signHeaders[k.toLowerCase()] = v;
      }

      const sortedNames = Object.keys(signHeaders).sort();
      const canonicalHeaders = sortedNames.map((k) => `${k}:${signHeaders[k]}\n`).join("");
      const signedHeaders = sortedNames.join(";");
      const canonicalRequest = [
        method,
        canonicalUri,
        canonicalQuery,
        canonicalHeaders,
        signedHeaders,
        payloadHash,
      ].join("\n");
      const scope = `${dateStamp}/${this.region}/s3/aws4_request`;
      const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256Hex(canonicalRequest)].join("\n");

      const kDate = hmacSha256(`AWS4${this.secretAccessKey}`, dateStamp);
      const kRegion = hmacSha256(kDate, this.region);
      const kService = hmacSha256(kRegion, "s3");
      const kSigning = hmacSha256(kService, "aws4_request");
      const signature = createHmac("sha256", kSigning).update(stringToSign).digest("hex");

      const reqHeaders: Record<string, string> = {
        ...(options.headers ?? {}),
        Authorization: `AWS4-HMAC-SHA256 Credential=${this.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
        "x-amz-content-sha256": payloadHash,
        "x-amz-date": amzDate,
      };
      if (options.contentType) reqHeaders["Content-Type"] = options.contentType;

      try {
        const res = await fetch(url, {
          method,
          headers: reqHeaders,
          body: method === "PUT" || method === "POST" ? new Uint8Array(bodyBytes) : undefined,
        });
        if (res.status >= 500 && attempt < maxAttempts) {
          await res.arrayBuffer().catch(() => undefined);
          await Bun.sleep(attempt * 250);
          continue;
        }
        return res;
      } catch (err) {
        lastErr = err;
        if (attempt < maxAttempts) await Bun.sleep(attempt * 250);
      }
    }
    throw lastErr ?? new Error(`R2 S3 ${method} ${canonicalUri} failed`);
  }

  private async assertOk(res: Response, context: string): Promise<void> {
    if (res.ok) return;
    const text = (await res.text().catch(() => "")).slice(0, 400);
    throw new Error(`${context}: HTTP ${res.status} ${text}`);
  }

  async put(
    key: string,
    value: ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | string | Blob | null,
  ): Promise<R2ObjectHeadLike | null> {
    const bytes = await toUint8Array(value);
    if (bytes.byteLength <= MULTIPART_THRESHOLD_BYTES) {
      const res = await this.s3Request("PUT", key, {
        body: bytes,
        contentType: "application/octet-stream",
      });
      await this.assertOk(res, `R2 PUT ${key}`);
      const etag = res.headers.get("etag") ?? undefined;
      await res.arrayBuffer().catch(() => undefined);
      return { key, size: bytes.byteLength, etag };
    }

    const initRes = await this.s3Request("POST", key, {
      query: [["uploads", ""]],
      contentType: "application/octet-stream",
    });
    await this.assertOk(initRes, `R2 CreateMultipartUpload ${key}`);
    const initXml = await initRes.text();
    const uploadId = /<UploadId>([^<]+)<\/UploadId>/u.exec(initXml)?.[1];
    if (!uploadId) {
      throw new Error(`Missing UploadId in R2 CreateMultipartUpload response for ${key}`);
    }

    const partCount = Math.ceil(bytes.byteLength / PART_SIZE_BYTES);
    const etags = new Array<string>(partCount);

    try {
      let nextIdx = 0;
      const worker = async () => {
        while (true) {
          const idx = nextIdx++;
          if (idx >= partCount) return;
          const partNumber = idx + 1;
          const start = idx * PART_SIZE_BYTES;
          const end = Math.min(bytes.byteLength, start + PART_SIZE_BYTES);
          const partRes = await this.s3Request("PUT", key, {
            query: [
              ["partNumber", String(partNumber)],
              ["uploadId", uploadId],
            ],
            body: bytes.subarray(start, end),
            contentType: "application/octet-stream",
          });
          await this.assertOk(partRes, `R2 UploadPart ${key} #${partNumber}`);
          const etag = partRes.headers.get("etag") ?? "";
          if (!etag) throw new Error(`Missing ETag for part #${partNumber} of ${key}`);
          etags[idx] = etag;
          await partRes.arrayBuffer().catch(() => undefined);
        }
      };

      await Promise.all(Array.from({ length: Math.min(MULTIPART_CONCURRENCY, partCount) }, () => worker()));
      const partsXml = etags
        .map((etag, idx) => `<Part><PartNumber>${idx + 1}</PartNumber><ETag>${escapeXml(etag)}</ETag></Part>`)
        .join("");
      const compRes = await this.s3Request("POST", key, {
        query: [["uploadId", uploadId]],
        body: `<CompleteMultipartUpload>${partsXml}</CompleteMultipartUpload>`,
        contentType: "application/xml",
      });
      await this.assertOk(compRes, `R2 CompleteMultipartUpload ${key}`);
      const etag = compRes.headers.get("etag") ?? undefined;
      const compXml = await compRes.text();
      if (/<Error>/u.test(compXml)) {
        throw new Error(`R2 CompleteMultipartUpload returned XML error: ${compXml.slice(0, 300)}`);
      }
      return { key, size: bytes.byteLength, etag };
    } catch (err) {
      await this.s3Request("DELETE", key, { query: [["uploadId", uploadId]], retries: 1 }).catch(() => undefined);
      throw err;
    }
  }

  async get(key: string, options?: { range?: R2RangeOption }): Promise<R2ObjectBodyLike | null> {
    const headers: Record<string, string> = {};
    if (options?.range) {
      const { offset, length, suffix } = options.range;
      if (suffix !== undefined) {
        headers.range = `bytes=-${suffix}`;
      } else {
        const start = offset ?? 0;
        if (length !== undefined) {
          headers.range = `bytes=${start}-${start + length - 1}`;
        } else {
          headers.range = `bytes=${start}-`;
        }
      }
    }

    const res = await this.s3Request("GET", key, { headers });
    if (res.status === 404) {
      await res.arrayBuffer().catch(() => undefined);
      return null;
    }
    if (res.status === 416) {
      const totalSize = parseContentRangeTotal(res.headers.get("content-range"), 0);
      await res.arrayBuffer().catch(() => undefined);
      return {
        key,
        size: totalSize,
        etag: res.headers.get("etag") ?? undefined,
        async arrayBuffer() {
          return new ArrayBuffer(0);
        },
      };
    }
    await this.assertOk(res, `R2 GET ${key}`);
    const buf = await res.arrayBuffer();
    const size =
      res.status === 206
        ? parseContentRangeTotal(res.headers.get("content-range"), buf.byteLength)
        : Number(res.headers.get("content-length") ?? buf.byteLength) || buf.byteLength;
    const etag = res.headers.get("etag") ?? undefined;
    return {
      key,
      size,
      etag,
      async arrayBuffer() {
        return buf;
      },
    };
  }

  async head(key: string): Promise<R2ObjectHeadLike | null> {
    const res = await this.s3Request("HEAD", key);
    if (res.status === 404) return null;
    await this.assertOk(res, `R2 HEAD ${key}`);
    const size = Number(res.headers.get("content-length") ?? "0");
    return {
      key,
      size: Number.isFinite(size) ? size : 0,
      etag: res.headers.get("etag") ?? undefined,
    };
  }

  async delete(keys: string | string[]): Promise<void> {
    for (const key of Array.isArray(keys) ? keys : [keys]) {
      const res = await this.s3Request("DELETE", key);
      if (res.status === 404 || res.status === 204 || res.status === 200) {
        await res.arrayBuffer().catch(() => undefined);
        continue;
      }
      await this.assertOk(res, `R2 DELETE ${key}`);
    }
  }

  async list(options?: { prefix?: string; cursor?: string; limit?: number }): Promise<R2ListResultLike> {
    const query: Array<[string, string]> = [["list-type", "2"]];
    if (options?.prefix) query.push(["prefix", options.prefix]);
    if (options?.cursor) query.push(["continuation-token", options.cursor]);
    if (options?.limit) query.push(["max-keys", String(options.limit)]);

    const res = await this.s3Request("GET", null, { query });
    await this.assertOk(res, "R2 ListObjectsV2");
    const xml = await res.text();

    const objects: R2ObjectHeadLike[] = [];
    for (const match of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/gu)) {
      const block = match[1]!;
      const keyMatch = /<Key>([^<]*)<\/Key>/u.exec(block);
      const sizeMatch = /<Size>(\d+)<\/Size>/u.exec(block);
      const etagMatch = /<ETag>([^<]*)<\/ETag>/u.exec(block);
      if (keyMatch) {
        objects.push({
          key: unescapeXml(keyMatch[1]!),
          size: sizeMatch ? Number(sizeMatch[1]) : 0,
          etag: etagMatch ? unescapeXml(etagMatch[1]!) : undefined,
        });
      }
    }

    const truncated = /<IsTruncated>true<\/IsTruncated>/u.test(xml);
    const nextCursorMatch = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/u.exec(xml);
    return {
      objects,
      truncated,
      cursor: truncated && nextCursorMatch ? unescapeXml(nextCursorMatch[1]!) : undefined,
    };
  }
}
