import { createHash } from "node:crypto";
import { createSignedReadUrl, encodeRfc3986, signSigV4Headers } from "../s3/sigv4";

export const DEFAULT_MULTIPART_THRESHOLD_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MULTIPART_PART_SIZE_BYTES = 8 * 1024 * 1024;
export const DEFAULT_MULTIPART_CONCURRENCY = 4;

export interface HappBucketObjectDescriptor {
  key: string;
  contentHash: string;
  sizeBytes: number;
  contentType: string;
  createdAt: string;
  etag?: string;
  versionId?: string;
  blake3Root?: string;
}

export interface HappBucketObjectHead {
  key: string;
  sizeBytes: number;
  contentType: string;
  etag?: string;
  lastModified?: string;
  versionId?: string;
  blake3Root?: string;
}

export interface HappBucketObjectStoreOptions {
  endpoint: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  region?: string;
  service?: string;
  provider?: string;
  maxObjectBytes?: number;
  multipartThresholdBytes?: number;
  multipartPartSizeBytes?: number;
  multipartConcurrency?: number;
  ensureBucket?: boolean;
  fetchImpl?: typeof fetch;
}

export class ObjectNotFoundError extends Error {
  readonly code = "IMMUTABLE_OBJECT_NOT_FOUND";
  constructor(message = "Object not found") {
    super(message);
    this.name = "ObjectNotFoundError";
  }
}

export class ObjectStoreUnavailableError extends Error {
  constructor(provider: string, detail?: string) {
    super(detail ? `Object store unavailable (${provider}): ${detail}` : `Object store unavailable: ${provider}`);
    this.name = "ObjectStoreUnavailableError";
  }
}

export class TenantObjectBoundaryError extends Error {
  constructor() {
    super("Object key is outside the resolved tenant boundary");
    this.name = "TenantObjectBoundaryError";
  }
}

export class ObjectIntegrityError extends Error {
  constructor(message = "Object content hash does not match expected digest") {
    super(message);
    this.name = "ObjectIntegrityError";
  }
}

export class ObjectTooLargeError extends Error {
  constructor(
    public readonly maxBytes: number,
    public readonly actualBytes: number,
  ) {
    super(`Object of ${actualBytes} bytes exceeds configured ${maxBytes}-byte ceiling`);
    this.name = "ObjectTooLargeError";
  }
}

export class HappBucketS3Error extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(`S3 HTTP ${status} (${code}): ${message}`);
    this.name = "HappBucketS3Error";
  }
}

export function sha256ContentHash(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function tenantContentObjectKey(tenantId: string, hash: string): string {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(tenantId)) {
    throw new TenantObjectBoundaryError();
  }
  if (!/^[a-f0-9]{64}$/.test(hash)) {
    throw new ObjectIntegrityError("Expected 64-character lowercase SHA-256 hex digest");
  }
  return `tenants/${tenantId}/objects/sha256/${hash.slice(0, 2)}/${hash}`;
}

export function assertTenantObjectBoundary(tenantId: string, key: string): void {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(tenantId)) {
    throw new TenantObjectBoundaryError();
  }
  if (!key.startsWith(`tenants/${tenantId}/objects/sha256/`)) {
    throw new TenantObjectBoundaryError();
  }
}

function unescapeXml(value: string): string {
  return value
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex: string) =>
      String.fromCodePoint(Number.parseInt(hex, 16)),
    )
    .replace(/&#(\d+);/g, (_m, dec: string) => String.fromCodePoint(Number.parseInt(dec, 10)))
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function parseS3ErrorXml(xml: string, status: number): HappBucketS3Error {
  const code = /<Code>([^<]+)<\/Code>/u.exec(xml)?.[1] ?? `HTTP_${status}`;
  const msg = /<Message>([^<]+)<\/Message>/u.exec(xml)?.[1] ?? xml.slice(0, 300);
  return new HappBucketS3Error(status, unescapeXml(code), unescapeXml(msg));
}

function extractHashFromKey(key: string): string {
  const seg = key.split("/").pop() ?? "";
  return /^[a-f0-9]{64}$/i.test(seg) ? seg.toLowerCase() : "";
}

function encodeObjectPath(bucket: string, key: string | null): string {
  if (!key) return `/${encodeRfc3986(bucket)}`;
  const cleanKey = key.replace(/^\/+/u, "");
  const encodedKey = cleanKey
    .split("/")
    .map((s) => encodeRfc3986(s))
    .join("/");
  return `/${encodeRfc3986(bucket)}/${encodedKey}`;
}

export type PutObjectInput =
  | {
      tenantId: string;
      key?: string;
      bytes: Uint8Array;
      contentType?: string;
      createdAt?: string;
      registration?: "caller";
    }
  | {
      tenantId?: string;
      key: string;
      bytes: Uint8Array;
      contentType?: string;
      createdAt?: string;
      registration?: "caller";
    };

export interface GetObjectInput {
  tenantId?: string;
  key: string;
  expectedContentHash?: string;
}

export interface GetRangeInput {
  tenantId?: string;
  key: string;
  start?: number;
  end?: number;
  expectedContentHash?: string;
}

export interface HeadObjectInput {
  tenantId?: string;
  key: string;
}

export interface DeleteObjectInput {
  tenantId?: string;
  key: string;
}

export interface ListObjectsInput {
  tenantId?: string;
  prefix?: string;
  delimiter?: string;
  maxKeys?: number;
}

export interface PresignGetInput {
  tenantId?: string;
  key: string;
  expiresInSeconds?: number;
}

/**
 * Zero-dependency TypeScript S3 SigV4 client for hAppBucket gateways (local, Docker, or Cloudflare Edge).
 * Supports direct S3 keys and content-addressed tenant object addressing, byte-range reads,
 * automatic multipart uploads, paginated listing, presigned read URLs, and health checks.
 */
export class HappBucketObjectStore {
  readonly provider: string;
  readonly maxObjectBytes?: number;

  private readonly endpoint: string;
  private readonly bucket: string;
  private readonly accessKeyId: string;
  private readonly secretAccessKey: string;
  private readonly region: string;
  private readonly service: string;
  private readonly multipartThresholdBytes: number;
  private readonly multipartPartSizeBytes: number;
  private readonly multipartConcurrency: number;
  private readonly ensureBucketFlag: boolean;
  private readonly fetchImpl: typeof fetch;
  private bucketEnsured = false;

  constructor(options: HappBucketObjectStoreOptions) {
    this.endpoint = options.endpoint.replace(/\/+$/u, "");
    this.bucket = options.bucket.replace(/^\/+|\/+$/gu, "");
    this.accessKeyId = options.accessKeyId;
    this.secretAccessKey = options.secretAccessKey;
    this.region = options.region ?? "us-east-1";
    this.service = options.service ?? "s3";
    this.provider = options.provider ?? "happbucket-s3";
    this.maxObjectBytes = options.maxObjectBytes;
    this.multipartThresholdBytes =
      options.multipartThresholdBytes ?? DEFAULT_MULTIPART_THRESHOLD_BYTES;
    this.multipartPartSizeBytes =
      options.multipartPartSizeBytes ?? DEFAULT_MULTIPART_PART_SIZE_BYTES;
    this.multipartConcurrency = Math.max(
      1,
      options.multipartConcurrency ?? DEFAULT_MULTIPART_CONCURRENCY,
    );
    this.ensureBucketFlag = options.ensureBucket ?? true;
    this.fetchImpl = options.fetchImpl ?? fetch;

    if (!this.endpoint || !this.bucket || !this.accessKeyId || !this.secretAccessKey) {
      throw new Error(
        "HappBucketObjectStore requires endpoint, bucket, accessKeyId, and secretAccessKey",
      );
    }
  }

  private resolveTargetKey(input: { tenantId?: string; key?: string }): string {
    if (input.key) {
      if (input.tenantId) {
        assertTenantObjectBoundary(input.tenantId, input.key);
      }
      return input.key;
    }
    throw new Error("Object key is required");
  }

  private async signedFetch(
    method: string,
    key: string | null,
    opts: {
      query?: Array<[string, string]>;
      headers?: Record<string, string>;
      body?: Uint8Array;
      unsignedPayload?: boolean;
    } = {},
  ): Promise<Response> {
    const url = new URL(`${this.endpoint}${encodeObjectPath(this.bucket, key)}`);
    for (const [k, v] of opts.query ?? []) {
      url.searchParams.append(k, v);
    }
    const body = opts.body ?? new Uint8Array(0);
    const headers = signSigV4Headers({
      method,
      url,
      headers: opts.headers,
      body,
      accessKeyId: this.accessKeyId,
      secretAccessKey: this.secretAccessKey,
      region: this.region,
      service: this.service,
      unsignedPayload: opts.unsignedPayload,
    });

    try {
      return await this.fetchImpl(url.toString(), {
        method,
        headers,
        body: method === "GET" || method === "HEAD" ? undefined : new Uint8Array(body),
      });
    } catch (err) {
      throw new ObjectStoreUnavailableError(
        this.provider,
        err instanceof Error ? err.message : String(err),
      );
    }
  }

  private async ensureBucketExists(): Promise<void> {
    if (this.bucketEnsured || !this.ensureBucketFlag) return;
    const headRes = await this.signedFetch("HEAD", null);
    if (headRes.status === 200) {
      this.bucketEnsured = true;
      return;
    }
    if (headRes.status === 404) {
      const putRes = await this.signedFetch("PUT", null);
      if (!putRes.ok) {
        const xml = await putRes.text().catch(() => "");
        throw parseS3ErrorXml(xml, putRes.status);
      }
      this.bucketEnsured = true;
      return;
    }
    const xml = await headRes.text().catch(() => "");
    throw parseS3ErrorXml(xml, headRes.status);
  }

  private async assertOk(res: Response): Promise<void> {
    if (res.ok) return;
    if (res.status === 404) {
      await res.arrayBuffer().catch(() => undefined);
      throw new ObjectNotFoundError();
    }
    const xml = await res.text().catch(() => "");
    if (res.status >= 500) {
      throw new ObjectStoreUnavailableError(this.provider, `HTTP ${res.status} ${xml.slice(0, 200)}`);
    }
    throw parseS3ErrorXml(xml, res.status);
  }

  async health(): Promise<{ ok: true; mode?: string; blobDriver?: string; manifestStore?: string }> {
    try {
      const res = await this.fetchImpl(`${this.endpoint}/health`);
      if (res.ok) {
        const data = (await res.json().catch(() => ({ ok: true }))) as {
          ok?: boolean;
          mode?: string;
          blobDriver?: string;
          manifestStore?: string;
        };
        if (data.ok === true) {
          return {
            ok: true,
            mode: data.mode,
            blobDriver: data.blobDriver,
            manifestStore: data.manifestStore,
          };
        }
      }
    } catch {
      // Fall back to authenticated HEAD /<bucket> below (e.g. edge workers without /health)
    }

    const headRes = await this.signedFetch("HEAD", null);
    if (headRes.status === 200 || headRes.status === 404) {
      return { ok: true };
    }
    const detail = await headRes.text().catch(() => "");
    throw new ObjectStoreUnavailableError(this.provider, `HTTP ${headRes.status} ${detail.slice(0, 120)}`);
  }

  async put(input: PutObjectInput): Promise<HappBucketObjectDescriptor> {
    const bytes = input.bytes;
    if (this.maxObjectBytes !== undefined && bytes.byteLength > this.maxObjectBytes) {
      throw new ObjectTooLargeError(this.maxObjectBytes, bytes.byteLength);
    }

    const contentType = input.contentType ?? "application/octet-stream";
    const createdAt = input.createdAt ?? new Date().toISOString();
    const contentHash = sha256ContentHash(bytes);

    let key: string;
    if (input.key) {
      key = this.resolveTargetKey({ tenantId: input.tenantId, key: input.key });
    } else if (input.tenantId) {
      key = tenantContentObjectKey(input.tenantId, contentHash);
    } else {
      throw new Error("put() requires either key or tenantId");
    }

    await this.ensureBucketExists();

    if (bytes.byteLength <= this.multipartThresholdBytes) {
      const res = await this.signedFetch("PUT", key, {
        body: bytes,
        headers: { "content-type": contentType },
      });
      await this.assertOk(res);
      const etag = res.headers.get("etag") ?? undefined;
      const versionId = res.headers.get("x-amz-version-id") ?? undefined;
      const blake3Root = res.headers.get("x-happbucket-blake3") ?? undefined;
      await res.arrayBuffer().catch(() => undefined);
      return {
        key,
        contentHash,
        sizeBytes: bytes.byteLength,
        contentType,
        createdAt,
        etag,
        versionId,
        blake3Root,
      };
    }

    const initRes = await this.signedFetch("POST", key, {
      query: [["uploads", ""]],
      headers: { "content-type": contentType },
    });
    await this.assertOk(initRes);
    const initXml = await initRes.text();
    const uploadId = /<UploadId>([^<]+)<\/UploadId>/u.exec(initXml)?.[1];
    if (!uploadId) {
      throw new HappBucketS3Error(500, "InvalidResponse", "Missing UploadId in CreateMultipartUpload response");
    }

    const partCount = Math.ceil(bytes.byteLength / this.multipartPartSizeBytes);
    const etags = new Array<string>(partCount);

    try {
      let nextIdx = 0;
      const worker = async () => {
        while (true) {
          const idx = nextIdx++;
          if (idx >= partCount) return;
          const partNumber = idx + 1;
          const start = idx * this.multipartPartSizeBytes;
          const end = Math.min(bytes.byteLength, start + this.multipartPartSizeBytes);
          const partRes = await this.signedFetch("PUT", key, {
            query: [
              ["partNumber", String(partNumber)],
              ["uploadId", uploadId],
            ],
            body: bytes.subarray(start, end),
          });
          await this.assertOk(partRes);
          const etag = partRes.headers.get("etag") ?? "";
          if (!etag) {
            throw new HappBucketS3Error(500, "MissingETag", `UploadPart #${partNumber} missing ETag`);
          }
          etags[idx] = etag;
          await partRes.arrayBuffer().catch(() => undefined);
        }
      };

      await Promise.all(
        Array.from({ length: Math.min(this.multipartConcurrency, partCount) }, () => worker()),
      );

      const partsXml = etags
        .map((etag, idx) => `<Part><PartNumber>${idx + 1}</PartNumber><ETag>${escapeXml(etag)}</ETag></Part>`)
        .join("");
      const compRes = await this.signedFetch("POST", key, {
        query: [["uploadId", uploadId]],
        body: new TextEncoder().encode(`<CompleteMultipartUpload>${partsXml}</CompleteMultipartUpload>`),
        headers: { "content-type": "application/xml" },
      });
      await this.assertOk(compRes);
      const etag = compRes.headers.get("etag") ?? undefined;
      const versionId = compRes.headers.get("x-amz-version-id") ?? undefined;
      await compRes.arrayBuffer().catch(() => undefined);

      return {
        key,
        contentHash,
        sizeBytes: bytes.byteLength,
        contentType,
        createdAt,
        etag,
        versionId,
      };
    } catch (err) {
      await this.signedFetch("DELETE", key, { query: [["uploadId", uploadId]] }).catch(() => undefined);
      throw err;
    }
  }

  async get(input: GetObjectInput): Promise<Uint8Array> {
    return this.getRange({
      tenantId: input.tenantId,
      key: input.key,
      expectedContentHash: input.expectedContentHash,
    });
  }

  async getRange(input: GetRangeInput): Promise<Uint8Array> {
    const key = this.resolveTargetKey(input);
    const headers: Record<string, string> = {};
    const hasRange = input.start !== undefined || input.end !== undefined;
    if (hasRange) {
      const start = input.start ?? 0;
      if (!Number.isInteger(start) || start < 0) {
        throw new Error(`Invalid range start: ${start}`);
      }
      if (input.end !== undefined) {
        if (!Number.isInteger(input.end) || input.end < start) {
          throw new Error(`Invalid byte range [${start}, ${input.end}]`);
        }
        headers.range = `bytes=${start}-${input.end}`;
      } else {
        headers.range = `bytes=${start}-`;
      }
    }

    const res = await this.signedFetch("GET", key, { headers });
    await this.assertOk(res);
    const bytes = new Uint8Array(await res.arrayBuffer());

    if (!hasRange && input.expectedContentHash) {
      const actualHash = sha256ContentHash(bytes);
      if (actualHash !== input.expectedContentHash.toLowerCase()) {
        throw new ObjectIntegrityError(
          `Object ${key} SHA-256 mismatch: expected ${input.expectedContentHash}, got ${actualHash}`,
        );
      }
    }
    return bytes;
  }

  async getStream(input: {
    tenantId?: string;
    key: string;
    start?: number;
    end?: number;
  }): Promise<ReadableStream<Uint8Array>> {
    const key = this.resolveTargetKey(input);
    const headers: Record<string, string> = {};
    if (input.start !== undefined || input.end !== undefined) {
      const start = input.start ?? 0;
      headers.range = input.end !== undefined ? `bytes=${start}-${input.end}` : `bytes=${start}-`;
    }
    const res = await this.signedFetch("GET", key, { headers });
    await this.assertOk(res);
    if (res.body) return res.body;
    const bytes = new Uint8Array(await res.arrayBuffer());
    return new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes);
        controller.close();
      },
    });
  }

  async head(input: HeadObjectInput): Promise<HappBucketObjectHead | null> {
    const key = this.resolveTargetKey(input);
    const res = await this.signedFetch("HEAD", key);
    if (res.status === 404) return null;
    await this.assertOk(res);
    return {
      key,
      sizeBytes: Number(res.headers.get("content-length") ?? "0") || 0,
      contentType: res.headers.get("content-type") ?? "application/octet-stream",
      etag: res.headers.get("etag") ?? undefined,
      lastModified: res.headers.get("last-modified") ?? undefined,
      versionId: res.headers.get("x-amz-version-id") ?? undefined,
      blake3Root: res.headers.get("x-happbucket-blake3") ?? undefined,
    };
  }

  async delete(input: DeleteObjectInput): Promise<void> {
    const key = this.resolveTargetKey(input);
    const res = await this.signedFetch("DELETE", key);
    if (res.status === 204 || res.status === 200 || res.status === 404) {
      await res.arrayBuffer().catch(() => undefined);
      return;
    }
    await this.assertOk(res);
  }

  async list(input: ListObjectsInput = {}): Promise<HappBucketObjectDescriptor[]> {
    let prefix = input.prefix ?? "";
    if (input.tenantId) {
      if (!/^[A-Za-z0-9_-]{1,128}$/.test(input.tenantId)) {
        throw new TenantObjectBoundaryError();
      }
      const tenantPrefix = `tenants/${input.tenantId}/objects/sha256/`;
      if (!prefix) {
        prefix = tenantPrefix;
      } else if (!prefix.startsWith(tenantPrefix)) {
        throw new TenantObjectBoundaryError();
      }
    }

    const descriptors: HappBucketObjectDescriptor[] = [];
    let continuationToken: string | undefined;

    do {
      const query: Array<[string, string]> = [["list-type", "2"]];
      if (prefix) query.push(["prefix", prefix]);
      if (input.delimiter) query.push(["delimiter", input.delimiter]);
      if (continuationToken) query.push(["continuation-token", continuationToken]);
      if (input.maxKeys) query.push(["max-keys", String(input.maxKeys)]);

      const res = await this.signedFetch("GET", null, { query });
      if (res.status === 404) {
        await res.arrayBuffer().catch(() => undefined);
        return [];
      }
      await this.assertOk(res);
      const xml = await res.text();

      for (const match of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/gu)) {
        const block = match[1]!;
        const keyRaw = /<Key>([^<]*)<\/Key>/u.exec(block)?.[1];
        if (!keyRaw) continue;
        const key = unescapeXml(keyRaw);
        const sizeRaw = /<Size>(\d+)<\/Size>/u.exec(block)?.[1];
        const etagRaw = /<ETag>([^<]*)<\/ETag>/u.exec(block)?.[1];
        const lastModRaw = /<LastModified>([^<]*)<\/LastModified>/u.exec(block)?.[1];

        descriptors.push({
          key,
          contentHash: extractHashFromKey(key),
          sizeBytes: sizeRaw ? Number(sizeRaw) : 0,
          contentType: "application/octet-stream",
          createdAt: lastModRaw ? unescapeXml(lastModRaw) : "",
          etag: etagRaw ? unescapeXml(etagRaw) : undefined,
        });
      }

      const isTruncated = /<IsTruncated>true<\/IsTruncated>/u.test(xml);
      const nextToken = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/u.exec(xml)?.[1];
      continuationToken = isTruncated && nextToken ? unescapeXml(nextToken) : undefined;
    } while (continuationToken);

    return descriptors;
  }

  async presignGet(input: PresignGetInput): Promise<string> {
    const key = this.resolveTargetKey(input);
    return createSignedReadUrl({
      baseUrl: this.endpoint,
      bucket: this.bucket,
      key,
      accessKeyId: this.accessKeyId,
      secretAccessKey: this.secretAccessKey,
      expiresInSeconds: input.expiresInSeconds ?? 300,
      region: this.region,
      service: this.service,
    });
  }

  createSignedReadUrl(input: PresignGetInput): Promise<string> {
    return this.presignGet(input);
  }
}

export function createHappBucketObjectStore(
  options: HappBucketObjectStoreOptions,
): HappBucketObjectStore {
  return new HappBucketObjectStore(options);
}
