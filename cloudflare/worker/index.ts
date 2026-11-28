/**
 * Cloudflare Worker + Durable Object (`HolochainNodeDO`) for hAppBucket (`holochain 0.7.1`).
 *
 * Read path (ZERO container wake when cached in DO SQLite):
 *   1. Edge AWS SigV4 verification (Authorization header + presigned query URLs) via `crypto.subtle`.
 *      Invalid, expired, or revoked credentials return 403 immediately at the edge.
 *   2. Durable Object SQLite cache (`buckets`, `manifests`, `revocations`) serves `HEAD`,
 *      `ListObjectsV2` (prefix, delimiter, `hb1:` continuation tokens), and metadata lookups.
 *   3. `GET` and `Range: 206` fetch only the 32-byte `HBK1` header and intersecting `4 MiB`
 *      ciphertext slices from R2 (`env.BLOBS`), unwrap the DEK via HKDF-SHA256 + AES-256-GCM,
 *      and decrypt only those chunks with `crypto.subtle` without waking the container.
 *
 * Write & cache-miss path:
 *   - Mutations (`PUT`, `DELETE`, `POST`, multipart uploads) and uncached reads wake the
 *     `HolochainNodeDO` container (`holochain 0.7.1` + `happbucket serve`) and refresh the
 *     DO SQLite cache on completion.
 */
import { Container, getContainer } from "@cloudflare/containers";
import { R2BlobDriver, type R2BucketLike } from "../../src/storage/r2";

export interface Env {
  HOLOCHAIN_NODE: DurableObjectNamespace<HolochainNodeDO>;
  BLOBS: R2Bucket & R2BucketLike;
  NODE_STATE: R2Bucket;

  SLEEP_AFTER?: string;
  CONTAINER_HTTP_PORT?: string;
  ALLOW_FRESH_INIT?: string;
  R2_BUCKET?: string;
  R2_PREFIX?: string;
  R2_BLOBS_PREFIX?: string;

  // Customer-provisioned secrets (via `wrangler secret put`)
  AWS_ACCESS_KEY_ID?: string;
  AWS_SECRET_ACCESS_KEY?: string;
  AWS_ACCESS_KEY_ID_2?: string;
  AWS_SECRET_ACCESS_KEY_2?: string;
  S3_CREDENTIALS_JSON?: string;
  HAPPBUCKET_MASTER_KEY?: string;
  LAIR_PASSPHRASE?: string;
  R2_ENVELOPE_KEY?: string;
  R2_S3_ENDPOINT?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  OPERATOR_SECRET?: string;
}

const SINGLETON_NODE_NAME = "primary-happbucket-node";
const DEFAULT_MAX_SKEW_SECONDS = 15 * 60;
const MAX_PRESIGN_EXPIRES_SECONDS = 7 * 24 * 60 * 60;
const HEADER_MAGIC = new Uint8Array([0x48, 0x42, 0x4b, 0x31]); // "HBK1"
const HEADER_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const CHUNK_OVERHEAD_BYTES = NONCE_BYTES + TAG_BYTES;

interface CachedManifest {
  bucket: string;
  key: string;
  versionId: string;
  etag: string;
  sizeBytes: number;
  plaintextSha256: string;
  blake3Root: string;
  contentType: string;
  blobRef: string;
  chunkSizeBytes: number;
  wrappedDek: string;
  createdAtMs: number;
  headerSalt?: string | null;
}

function resolveS3Credentials(env: Env): Map<string, string> {
  const map = new Map<string, string>();
  if (env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY) {
    map.set(env.AWS_ACCESS_KEY_ID, env.AWS_SECRET_ACCESS_KEY);
  }
  if (env.AWS_ACCESS_KEY_ID_2 && env.AWS_SECRET_ACCESS_KEY_2) {
    map.set(env.AWS_ACCESS_KEY_ID_2, env.AWS_SECRET_ACCESS_KEY_2);
  }
  if (env.S3_CREDENTIALS_JSON) {
    try {
      const parsed = JSON.parse(env.S3_CREDENTIALS_JSON) as Array<{
        accessKeyId?: string;
        secretAccessKey?: string;
        active?: boolean;
      }>;
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (item?.active !== false && item?.accessKeyId && item?.secretAccessKey) {
            map.set(item.accessKeyId, item.secretAccessKey);
          }
        }
      }
    } catch {
      // Ignore malformed optional S3_CREDENTIALS_JSON
    }
  }
  return map;
}

function encodeRfc3986(str: string): string {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function unescapeXml(value: string): string {
  return value
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

function parseDeletedXmlKeys(xml: string): string[] {
  const keys: string[] = [];
  for (const match of xml.matchAll(/<Deleted>[\s\S]*?<Key>([^<]+)<\/Key>[\s\S]*?<\/Deleted>/gu)) {
    keys.push(unescapeXml(match[1]!));
  }
  return keys;
}

function s3ErrorXml(code: string, message: string, resource = ""): string {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    "<Error>",
    `  <Code>${escapeXml(code)}</Code>`,
    `  <Message>${escapeXml(message)}</Message>`,
    resource ? `  <Resource>${escapeXml(resource)}</Resource>` : "",
    "</Error>",
  ]
    .filter(Boolean)
    .join("\n");
}

function xmlResponse(status: number, body: string, headers: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: { "content-type": "application/xml; charset=utf-8", ...headers },
  });
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function constantTimeHexEqual(aHex: string, bHex: string): boolean {
  if (aHex.length !== bHex.length || !/^[0-9a-f]+$/i.test(aHex) || !/^[0-9a-f]+$/i.test(bHex)) {
    return false;
  }
  return constantTimeEqualBytes(hexToBytes(aHex.toLowerCase()), hexToBytes(bHex.toLowerCase()));
}

async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes: Uint8Array<ArrayBuffer> =
    typeof data === "string"
      ? new TextEncoder().encode(data)
      : data.buffer instanceof ArrayBuffer && data.byteOffset === 0 && data.byteLength === data.buffer.byteLength
        ? (data as Uint8Array<ArrayBuffer>)
        : new Uint8Array(data);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

async function hmacRaw(key: Uint8Array | string, data: string): Promise<Uint8Array> {
  const rawKey = typeof key === "string" ? new TextEncoder().encode(key) : new Uint8Array(key);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(data));
  return new Uint8Array(sig);
}

function parseAmzDateMs(amzDate: string): number | null {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(amzDate);
  if (!m) return null;
  const ms = Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.000Z`);
  return Number.isNaN(ms) ? null : ms;
}

function canonicalizeUri(pathname: string): string {
  if (!pathname || pathname === "/") return "/";
  return pathname
    .split("/")
    .map((seg) => {
      try {
        return encodeRfc3986(decodeURIComponent(seg));
      } catch {
        return encodeRfc3986(seg);
      }
    })
    .join("/");
}

function canonicalizeQuery(searchParams: URLSearchParams, excludeKeys: Set<string> = new Set()): string {
  const pairs: Array<[string, string]> = [];
  for (const [k, v] of searchParams.entries()) {
    if (excludeKeys.has(k)) continue;
    pairs.push([encodeRfc3986(k), encodeRfc3986(v)]);
  }
  pairs.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

function canonicalizeHeaders(
  headers: Headers,
  signedHeaderNames: string[],
  fallbackHost: string,
): { canonicalHeaders: string; signedHeadersStr: string } | null {
  const normalized = signedHeaderNames.map((h) => h.trim().toLowerCase()).filter(Boolean);
  const uniqueSorted = Array.from(new Set(normalized)).sort();
  if (uniqueSorted.length !== normalized.length) return null;

  let canonicalHeaders = "";
  for (const name of uniqueSorted) {
    let val = headers.get(name);
    if (val === null && name === "host") val = fallbackHost;
    if (val === null) return null;
    canonicalHeaders += `${name}:${val.trim().replace(/\s+/g, " ")}\n`;
  }
  return { canonicalHeaders, signedHeadersStr: uniqueSorted.join(";") };
}

async function computeSigV4Signature(input: {
  method: string;
  canonicalUri: string;
  canonicalQuery: string;
  canonicalHeaders: string;
  signedHeaders: string;
  payloadHash: string;
  amzDate: string;
  dateStamp: string;
  region: string;
  service: string;
  secretAccessKey: string;
}): Promise<string> {
  const canonicalRequest = [
    input.method.toUpperCase(),
    input.canonicalUri,
    input.canonicalQuery,
    input.canonicalHeaders,
    input.signedHeaders,
    input.payloadHash,
  ].join("\n");
  const scope = `${input.dateStamp}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    input.amzDate,
    scope,
    await sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = await hmacRaw(`AWS4${input.secretAccessKey}`, input.dateStamp);
  const kRegion = await hmacRaw(kDate, input.region);
  const kService = await hmacRaw(kRegion, input.service);
  const kSigning = await hmacRaw(kService, "aws4_request");
  return bytesToHex(await hmacRaw(kSigning, stringToSign));
}

async function verifySigV4Edge(input: {
  method: string;
  url: URL;
  headers: Headers;
  body: Uint8Array;
  credentials: Map<string, string>;
}): Promise<{ ok: true; accessKeyId: string } | { ok: false; code: string; message: string }> {
  if (input.credentials.size === 0) {
    return { ok: false, code: "InvalidAccessKeyId", message: "Access key not configured" };
  }

  const nowMs = Date.now();
  const maxSkewMs = DEFAULT_MAX_SKEW_SECONDS * 1000;
  const params = input.url.searchParams;
  const isPresigned = params.has("X-Amz-Algorithm") || params.has("X-Amz-Signature");

  if (isPresigned) {
    const algorithm = params.get("X-Amz-Algorithm");
    const credential = params.get("X-Amz-Credential");
    const amzDate = params.get("X-Amz-Date");
    const expiresRaw = params.get("X-Amz-Expires");
    const signedHeadersRaw = params.get("X-Amz-SignedHeaders");
    const providedSig = params.get("X-Amz-Signature");

    if (
      algorithm !== "AWS4-HMAC-SHA256" ||
      !credential ||
      !amzDate ||
      !expiresRaw ||
      !signedHeadersRaw ||
      !providedSig
    ) {
      return { ok: false, code: "AuthorizationHeaderMalformed", message: "Invalid presigned SigV4 parameters" };
    }
    const credMatch = /^([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request$/.exec(credential);
    if (!credMatch) {
      return { ok: false, code: "AuthorizationHeaderMalformed", message: "Invalid X-Amz-Credential scope" };
    }
    const [, keyId, dateStamp, region, service] = credMatch;
    if (service !== "s3") return { ok: false, code: "SignatureDoesNotMatch", message: "Invalid service" };
    const secretAccessKey = input.credentials.get(keyId!);
    if (!secretAccessKey) return { ok: false, code: "InvalidAccessKeyId", message: "Unknown access key" };

    const reqMs = parseAmzDateMs(amzDate);
    if (reqMs === null || !amzDate.startsWith(dateStamp!)) {
      return { ok: false, code: "AuthorizationHeaderMalformed", message: "Invalid X-Amz-Date" };
    }
    const expiresSec = Number(expiresRaw);
    if (!Number.isInteger(expiresSec) || expiresSec < 1 || expiresSec > MAX_PRESIGN_EXPIRES_SECONDS) {
      return { ok: false, code: "AuthorizationHeaderMalformed", message: "Invalid X-Amz-Expires" };
    }
    if (reqMs - nowMs > maxSkewMs) {
      return { ok: false, code: "RequestTimeTooSkewed", message: "Presigned timestamp too far in future" };
    }
    if (nowMs > reqMs + expiresSec * 1000) {
      return { ok: false, code: "ExpiredToken", message: "Presigned URL has expired" };
    }

    const signedNames = signedHeadersRaw.split(";");
    if (!signedNames.includes("host")) {
      return { ok: false, code: "AuthorizationHeaderMalformed", message: "SignedHeaders must include host" };
    }
    const canonicalHdrs = canonicalizeHeaders(input.headers, signedNames, input.url.host);
    if (!canonicalHdrs) {
      return { ok: false, code: "AuthorizationHeaderMalformed", message: "Missing signed header" };
    }
    const expectedSig = await computeSigV4Signature({
      method: input.method,
      canonicalUri: canonicalizeUri(input.url.pathname),
      canonicalQuery: canonicalizeQuery(params, new Set(["X-Amz-Signature"])),
      canonicalHeaders: canonicalHdrs.canonicalHeaders,
      signedHeaders: canonicalHdrs.signedHeadersStr,
      payloadHash: "UNSIGNED-PAYLOAD",
      amzDate,
      dateStamp: dateStamp!,
      region: region!,
      service: service!,
      secretAccessKey,
    });
    if (!constantTimeHexEqual(providedSig, expectedSig)) {
      return { ok: false, code: "SignatureDoesNotMatch", message: "Presigned signature mismatch" };
    }
    return { ok: true, accessKeyId: keyId! };
  }

  const authHeader = input.headers.get("authorization");
  if (!authHeader) return { ok: false, code: "AccessDenied", message: "Missing Authorization header" };

  const match =
    /^AWS4-HMAC-SHA256\s+Credential=([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-fA-F]{64})$/.exec(
      authHeader.trim(),
    );
  if (!match) {
    return { ok: false, code: "AuthorizationHeaderMalformed", message: "Malformed Authorization header" };
  }
  const [, keyId, dateStamp, region, service, signedHeadersRaw, providedSig] = match;
  if (service !== "s3") return { ok: false, code: "SignatureDoesNotMatch", message: "Invalid service" };
  const secretAccessKey = input.credentials.get(keyId!);
  if (!secretAccessKey) return { ok: false, code: "InvalidAccessKeyId", message: "Unknown access key" };

  const amzDate = input.headers.get("x-amz-date");
  if (!amzDate) return { ok: false, code: "AccessDenied", message: "Missing x-amz-date header" };
  const reqMs = parseAmzDateMs(amzDate);
  if (reqMs === null || !amzDate.startsWith(dateStamp!)) {
    return { ok: false, code: "AuthorizationHeaderMalformed", message: "Invalid x-amz-date" };
  }
  if (Math.abs(nowMs - reqMs) > maxSkewMs) {
    return { ok: false, code: "RequestTimeTooSkewed", message: "Request timestamp skewed" };
  }

  const signedNames = signedHeadersRaw!.split(";");
  if (!signedNames.includes("host")) {
    return { ok: false, code: "AuthorizationHeaderMalformed", message: "SignedHeaders must include host" };
  }
  const canonicalHdrs = canonicalizeHeaders(input.headers, signedNames, input.url.host);
  if (!canonicalHdrs) {
    return { ok: false, code: "AuthorizationHeaderMalformed", message: "Missing signed header" };
  }

  const contentShaHeader = input.headers.get("x-amz-content-sha256");
  let payloadHash: string;
  if (contentShaHeader === "UNSIGNED-PAYLOAD") {
    payloadHash = "UNSIGNED-PAYLOAD";
  } else {
    const actualBodySha = await sha256Hex(input.body);
    if (contentShaHeader !== null) {
      if (!constantTimeHexEqual(contentShaHeader, actualBodySha)) {
        return { ok: false, code: "SignatureDoesNotMatch", message: "x-amz-content-sha256 mismatch" };
      }
      payloadHash = contentShaHeader.toLowerCase();
    } else {
      payloadHash = actualBodySha;
    }
  }

  const expectedSig = await computeSigV4Signature({
    method: input.method,
    canonicalUri: canonicalizeUri(input.url.pathname),
    canonicalQuery: canonicalizeQuery(params),
    canonicalHeaders: canonicalHdrs.canonicalHeaders,
    signedHeaders: canonicalHdrs.signedHeadersStr,
    payloadHash,
    amzDate,
    dateStamp: dateStamp!,
    region: region!,
    service: service!,
    secretAccessKey,
  });
  if (!constantTimeHexEqual(providedSig!, expectedSig)) {
    return { ok: false, code: "SignatureDoesNotMatch", message: "Request signature mismatch" };
  }
  return { ok: true, accessKeyId: keyId! };
}

async function hkdfSubkey(keyMaterial: Uint8Array, salt: Uint8Array, info: string): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey("raw", new Uint8Array(keyMaterial), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(salt),
      info: new TextEncoder().encode(info),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
}

async function unwrapDekWebCrypto(
  masterKey: Uint8Array,
  bucket: string,
  key: string,
  wrapped: string,
): Promise<Uint8Array> {
  const parts = wrapped.split(":");
  if (parts.length !== 3 || parts[0] !== "v1") {
    throw new Error("Unsupported wrapped_dek format");
  }
  const nonce = base64ToBytes(parts[1]!);
  const payload = base64ToBytes(parts[2]!);
  const wrapKey = await hkdfSubkey(
    masterKey,
    new TextEncoder().encode(`happbucket-wrap:${bucket}/${key}`),
    "happbucket-dek-wrap-v1",
  );
  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: new Uint8Array(nonce),
      additionalData: new TextEncoder().encode(`${bucket}/${key}`),
    },
    wrapKey,
    new Uint8Array(payload),
  );
  return new Uint8Array(plain);
}

function decodeChunkedHeader(bytes: Uint8Array): { chunkSizeBytes: number; plaintextSize: number; salt: Uint8Array } {
  if (bytes.byteLength < HEADER_BYTES) throw new Error("Header truncated");
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== HEADER_MAGIC[i]) throw new Error("Invalid HBK1 header");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, HEADER_BYTES);
  const chunkSizeBytes = view.getUint32(4, false);
  const plaintextSize = Number(view.getBigUint64(8, false));
  return { chunkSizeBytes, plaintextSize, salt: new Uint8Array(bytes.subarray(16, 32)) };
}

function buildChunkAad(salt: Uint8Array, chunkIndex: number, isFinal: boolean): Uint8Array {
  const aad = new Uint8Array(21);
  aad.set(salt, 0);
  new DataView(aad.buffer).setUint32(16, chunkIndex, false);
  aad[20] = isFinal ? 1 : 0;
  return aad;
}

async function decryptEdgeChunkRecord(
  record: Uint8Array,
  dek: Uint8Array,
  salt: Uint8Array,
  chunkIndex: number,
  isFinal: boolean,
): Promise<Uint8Array> {
  const nonce = record.subarray(0, NONCE_BYTES);
  const ctAndTag = record.subarray(NONCE_BYTES);
  const chunkKey = await hkdfSubkey(dek, salt, `happbucket-chunk-v1:${chunkIndex}`);
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: new Uint8Array(nonce),
        additionalData: new Uint8Array(buildChunkAad(salt, chunkIndex, isFinal)),
      },
      chunkKey,
      new Uint8Array(ctAndTag),
    ),
  );
}

async function openChunkedRangeEdge(
  blobs: R2BlobDriver,
  blobRef: string,
  dek: Uint8Array,
  start: number,
  end: number,
  knownHeader?: { chunkSizeBytes: number; plaintextSize: number; salt: Uint8Array },
): Promise<{ data: Uint8Array; saltHex: string }> {
  const header = knownHeader ?? decodeChunkedHeader(await blobs.getRange(blobRef, 0, HEADER_BYTES - 1));
  const { chunkSizeBytes, plaintextSize, salt } = header;
  const numChunks = Math.ceil(plaintextSize / chunkSizeBytes);
  const firstChunk = Math.floor(start / chunkSizeBytes);
  const lastChunk = Math.floor(end / chunkSizeBytes);
  const stride = chunkSizeBytes + CHUNK_OVERHEAD_BYTES;

  const ctStart = HEADER_BYTES + firstChunk * stride;
  const lastChunkPlainLen =
    lastChunk === numChunks - 1 ? plaintextSize - lastChunk * chunkSizeBytes : chunkSizeBytes;
  const ctEnd = HEADER_BYTES + lastChunk * stride + lastChunkPlainLen + CHUNK_OVERHEAD_BYTES - 1;
  const window = await blobs.getRange(blobRef, ctStart, ctEnd);

  const out = new Uint8Array(end - start + 1);
  let outPos = 0;
  let winOffset = 0;

  for (let chunkIndex = firstChunk; chunkIndex <= lastChunk; chunkIndex++) {
    const chunkPlainStart = chunkIndex * chunkSizeBytes;
    const chunkPlainLen = Math.min(chunkSizeBytes, plaintextSize - chunkPlainStart);
    const recordLen = chunkPlainLen + CHUNK_OVERHEAD_BYTES;
    const isFinal = chunkIndex === numChunks - 1;
    const record = window.subarray(winOffset, winOffset + recordLen);
    const plain = await decryptEdgeChunkRecord(record, dek, salt, chunkIndex, isFinal);

    const sliceStart = Math.max(0, start - chunkPlainStart);
    const sliceEnd = Math.min(chunkPlainLen, end - chunkPlainStart + 1);
    const slice = plain.subarray(sliceStart, sliceEnd);
    out.set(slice, outPos);
    outPos += slice.byteLength;
    winOffset += recordLen;
  }

  return { data: out, saltHex: bytesToHex(salt) };
}

async function openChunkedStreamEdge(
  blobs: R2BlobDriver,
  blobRef: string,
  dek: Uint8Array,
  start: number,
  end: number,
  knownHeader?: { chunkSizeBytes: number; plaintextSize: number; salt: Uint8Array },
): Promise<{ stream: ReadableStream<Uint8Array>; saltHex: string }> {
  const header = knownHeader ?? decodeChunkedHeader(await blobs.getRange(blobRef, 0, HEADER_BYTES - 1));
  const { chunkSizeBytes, plaintextSize, salt } = header;
  const numChunks = Math.ceil(plaintextSize / chunkSizeBytes);
  const firstChunk = Math.floor(start / chunkSizeBytes);
  const lastChunk = Math.floor(end / chunkSizeBytes);
  const stride = chunkSizeBytes + CHUNK_OVERHEAD_BYTES;

  let chunkIndex = firstChunk;
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (chunkIndex > lastChunk) {
        controller.close();
        return;
      }
      const idx = chunkIndex++;
      const chunkPlainStart = idx * chunkSizeBytes;
      const chunkPlainLen = Math.min(chunkSizeBytes, plaintextSize - chunkPlainStart);
      const recordLen = chunkPlainLen + CHUNK_OVERHEAD_BYTES;
      const ctStart = HEADER_BYTES + idx * stride;
      const ctEnd = ctStart + recordLen - 1;
      const record = await blobs.getRange(blobRef, ctStart, ctEnd);
      const plain = await decryptEdgeChunkRecord(record, dek, salt, idx, idx === numChunks - 1);
      const sliceStart = Math.max(0, start - chunkPlainStart);
      const sliceEnd = Math.min(chunkPlainLen, end - chunkPlainStart + 1);
      controller.enqueue(plain.subarray(sliceStart, sliceEnd));
    },
  });
  return { stream, saltHex: bytesToHex(salt) };
}

function parseByteRange(rangeHeader: string, totalSize: number): { ok: true; start: number; end: number } | { ok: false } {
  const m = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim());
  if (!m || (!m[1] && !m[2]) || totalSize === 0) return { ok: false };
  const start = m[1] ? Number(m[1]) : Math.max(0, totalSize - Number(m[2]));
  const end = m[2] ? (m[1] ? Math.min(totalSize - 1, Number(m[2])) : totalSize - 1) : totalSize - 1;
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || start >= totalSize || end < start) {
    return { ok: false };
  }
  return { ok: true, start, end };
}

function parsePath(pathname: string): { bucket: string; key: string | null } | null {
  const trimmed = pathname.startsWith("/") ? pathname.slice(1) : pathname;
  if (!trimmed) return null;
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx === -1) return { bucket: decodeURIComponent(trimmed), key: null };
  const bucket = decodeURIComponent(trimmed.slice(0, slashIdx));
  const rawKey = trimmed.slice(slashIdx + 1);
  if (!rawKey) return { bucket, key: null };
  return {
    bucket,
    key: rawKey
      .split("/")
      .map((s) => decodeURIComponent(s))
      .join("/"),
  };
}

function encodeCursor(token: string): string {
  return `hb1:${bytesToHex(new TextEncoder().encode(token))}`;
}

function decodeCursor(token: string): string {
  if (!token.startsWith("hb1:")) throw new Error("Invalid continuation-token");
  return new TextDecoder().decode(hexToBytes(token.slice(4)));
}

function verifyOperatorSecret(request: Request, secret: string | undefined): boolean {
  if (!secret) return false;
  const given = request.headers.get("x-operator-secret") ?? "";
  const enc = new TextEncoder();
  return constantTimeEqualBytes(enc.encode(given), enc.encode(secret));
}

export class HolochainNodeDO extends Container<Env> {
  defaultPort = 8080;
  enableInternet = true;
  sleepAfter = "2m";
  private schemaReady = false;
  private lastLifecycle: { event: string; exitCode?: number; reason?: string; error?: string; atUtc: string } | null = null;

  override onStart(): void {
    this.lastLifecycle = { event: "onStart", atUtc: new Date().toISOString() };
    console.log(`[HolochainNodeDO] container started (sleepAfter=${this.sleepAfter}, port=${this.defaultPort})`);
  }

  override onStop(params: { exitCode: number; reason: string }): void {
    this.lastLifecycle = {
      event: "onStop",
      exitCode: params.exitCode,
      reason: params.reason,
      atUtc: new Date().toISOString(),
    };
    console.error(`[HolochainNodeDO] container stopped exitCode=${params.exitCode} reason=${params.reason}`);
  }

  override onError(error: unknown): void {
    const msg = error instanceof Error ? error.message : String(error);
    this.lastLifecycle = {
      event: "onError",
      error: msg,
      atUtc: new Date().toISOString(),
    };
    console.error("[HolochainNodeDO] container error:", msg);
  }

  constructor(ctx: ConstructorParameters<typeof Container<Env>>[0], env: Env) {
    super(ctx, env);
    if (env.SLEEP_AFTER) this.sleepAfter = env.SLEEP_AFTER;
    if (env.CONTAINER_HTTP_PORT) this.defaultPort = Number.parseInt(env.CONTAINER_HTTP_PORT, 10) || 8080;

    this.envVars = {
      MALLOC_ARENA_MAX: "2",
      HOLOCHAIN_DATA_DIR: "/var/lib/happbucket/data",
      ADMIN_PORT: "4444",
      GATEWAY_PORT: String(this.defaultPort),
      HAPPBUCKET_INTERNAL_PORT: "8787",
      HAPPBUCKET_BLOB_DRIVER: "r2",
      HAPPBUCKET_TRUST_FORWARDED_HOST: "1",
      MIN_FREE_BYTES: "536870912",
      ALLOW_FRESH_INIT: env.ALLOW_FRESH_INIT ?? "1",
      AWS_ACCESS_KEY_ID: env.AWS_ACCESS_KEY_ID ?? "",
      AWS_SECRET_ACCESS_KEY: env.AWS_SECRET_ACCESS_KEY ?? "",
      AWS_ACCESS_KEY_ID_2: env.AWS_ACCESS_KEY_ID_2 ?? "",
      AWS_SECRET_ACCESS_KEY_2: env.AWS_SECRET_ACCESS_KEY_2 ?? "",
      S3_CREDENTIALS_JSON: env.S3_CREDENTIALS_JSON ?? "",
      HAPPBUCKET_MASTER_KEY: env.HAPPBUCKET_MASTER_KEY ?? "",
      LAIR_PASSPHRASE: env.LAIR_PASSPHRASE ?? "",
      R2_BACKEND: "s3-aead",
      R2_BUCKET: env.R2_BUCKET ?? "happbucket-node-state",
      R2_PREFIX: env.R2_PREFIX ?? "conductor-state",
      R2_BLOBS_PREFIX: env.R2_BLOBS_PREFIX ?? "happbucket",
      R2_ENVELOPE_KEY: env.R2_ENVELOPE_KEY ?? "",
      R2_S3_ENDPOINT: env.R2_S3_ENDPOINT ?? "",
      R2_ACCESS_KEY_ID: env.R2_ACCESS_KEY_ID ?? "",
      R2_SECRET_ACCESS_KEY: env.R2_SECRET_ACCESS_KEY ?? "",
    };
  }

  private ensureCacheSchema(): void {
    if (this.schemaReady) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS buckets (
        bucket TEXT PRIMARY KEY,
        created_at_ms INTEGER NOT NULL
      )
    `);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS manifests (
        bucket TEXT NOT NULL,
        key TEXT NOT NULL,
        version_id TEXT NOT NULL,
        etag TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        plaintext_sha256 TEXT NOT NULL,
        blake3_root TEXT NOT NULL,
        content_type TEXT NOT NULL,
        blob_ref TEXT NOT NULL,
        chunk_size_bytes INTEGER NOT NULL,
        wrapped_dek TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        header_salt TEXT,
        PRIMARY KEY (bucket, key)
      )
    `);
    try {
      this.ctx.storage.sql.exec("ALTER TABLE manifests ADD COLUMN header_salt TEXT");
    } catch {
      // Column already present
    }
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS revocations (
        key_id TEXT PRIMARY KEY,
        revoked_at_ms INTEGER NOT NULL
      )
    `);
    this.schemaReady = true;
  }

  private isKeyRevoked(keyId: string): boolean {
    this.ensureCacheSchema();
    const rows = this.ctx.storage.sql
      .exec("SELECT key_id FROM revocations WHERE key_id = ? LIMIT 1", keyId)
      .toArray();
    return rows.length > 0;
  }

  private getCachedBucket(bucket: string): boolean {
    this.ensureCacheSchema();
    const rows = this.ctx.storage.sql
      .exec("SELECT bucket FROM buckets WHERE bucket = ? LIMIT 1", bucket)
      .toArray();
    return rows.length > 0;
  }

  private upsertCachedManifest(m: CachedManifest): void {
    this.ensureCacheSchema();
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO buckets (bucket, created_at_ms) VALUES (?, ?)",
      m.bucket,
      m.createdAtMs,
    );
    this.ctx.storage.sql.exec(
      `INSERT OR REPLACE INTO manifests (
         bucket, key, version_id, etag, size_bytes, plaintext_sha256, blake3_root,
         content_type, blob_ref, chunk_size_bytes, wrapped_dek, created_at_ms
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      m.bucket,
      m.key,
      m.versionId,
      m.etag,
      m.sizeBytes,
      m.plaintextSha256,
      m.blake3Root,
      m.contentType,
      m.blobRef,
      m.chunkSizeBytes,
      m.wrappedDek,
      m.createdAtMs,
    );
  }

  private async syncManifestFromContainer(bucket: string, key: string): Promise<void> {
    try {
      const res = await this.containerFetch(
        new Request(
          `http://container/_internal/manifest?bucket=${encodeURIComponent(bucket)}&key=${encodeURIComponent(key)}`,
          { method: "GET" },
        ),
      );
      if (!res.ok) return;
      const body = (await res.json()) as { ok?: boolean; manifest?: CachedManifest };
      if (body.ok && body.manifest) {
        this.upsertCachedManifest(body.manifest);
      }
    } catch {
      // Cache sync best-effort; Holochain remains source of truth
    }
  }

  private async syncBucketFromContainer(bucket: string): Promise<void> {
    try {
      const res = await this.containerFetch(
        new Request(`http://container/_internal/list?bucket=${encodeURIComponent(bucket)}`, {
          method: "GET",
        }),
      );
      if (!res.ok) return;
      const body = (await res.json()) as {
        ok?: boolean;
        bucketExists?: boolean;
        createdAtMs?: number;
        manifests?: CachedManifest[];
      };
      if (!body.ok || !body.bucketExists) return;
      this.ensureCacheSchema();
      this.ctx.storage.sql.exec(
        "INSERT OR IGNORE INTO buckets (bucket, created_at_ms) VALUES (?, ?)",
        bucket,
        body.createdAtMs ?? Date.now(),
      );
      for (const m of body.manifests ?? []) {
        this.upsertCachedManifest(m);
      }
    } catch {
      // Cache sync best-effort
    }
  }

  private getCachedManifest(bucket: string, key: string): CachedManifest | null {
    this.ensureCacheSchema();
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT bucket, key, version_id, etag, size_bytes, plaintext_sha256, blake3_root,
                content_type, blob_ref, chunk_size_bytes, wrapped_dek, created_at_ms, header_salt
         FROM manifests WHERE bucket = ? AND key = ? LIMIT 1`,
        bucket,
        key,
      )
      .toArray();
    const row = rows[0] as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      bucket: String(row.bucket),
      key: String(row.key),
      versionId: String(row.version_id),
      etag: String(row.etag),
      sizeBytes: Number(row.size_bytes),
      plaintextSha256: String(row.plaintext_sha256),
      blake3Root: String(row.blake3_root),
      contentType: String(row.content_type),
      blobRef: String(row.blob_ref),
      chunkSizeBytes: Number(row.chunk_size_bytes),
      wrappedDek: String(row.wrapped_dek),
      createdAtMs: Number(row.created_at_ms),
      headerSalt: typeof row.header_salt === "string" ? row.header_salt : null,
    };
  }

  private listCachedObjects(
    bucket: string,
    prefix: string,
    delimiter: string | undefined,
    continuationToken: string | undefined,
    maxKeys: number,
  ): string {
    this.ensureCacheSchema();
    const rows = (
      prefix
        ? this.ctx.storage.sql.exec(
            `SELECT key, etag, size_bytes, created_at_ms FROM manifests
             WHERE bucket = ? AND substr(key, 1, ?) = ? ORDER BY key ASC`,
            bucket,
            prefix.length,
            prefix,
          )
        : this.ctx.storage.sql.exec(
            `SELECT key, etag, size_bytes, created_at_ms FROM manifests
             WHERE bucket = ? ORDER BY key ASC`,
            bucket,
          )
    ).toArray() as Array<{ key: string; etag: string; size_bytes: number; created_at_ms: number }>;

    const afterMarker = continuationToken ? decodeCursor(continuationToken) : null;
    const seenPrefixes = new Set<string>();
    const items: Array<
      | { kind: "object"; sortKey: string; key: string; etag: string; sizeBytes: number; createdAtMs: number }
      | { kind: "prefix"; sortKey: string }
    > = [];

    for (const row of rows) {
      if (delimiter) {
        const rest = row.key.slice(prefix.length);
        const idx = rest.indexOf(delimiter);
        if (idx !== -1) {
          const cp = `${prefix}${rest.slice(0, idx + delimiter.length)}`;
          if (!seenPrefixes.has(cp)) {
            seenPrefixes.add(cp);
            items.push({ kind: "prefix", sortKey: cp });
          }
          continue;
        }
      }
      items.push({
        kind: "object",
        sortKey: row.key,
        key: row.key,
        etag: row.etag,
        sizeBytes: row.size_bytes,
        createdAtMs: row.created_at_ms,
      });
    }

    items.sort((a, b) => (a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : 0));
    const filtered = afterMarker !== null ? items.filter((i) => i.sortKey > afterMarker) : items;
    const isTruncated = filtered.length > maxKeys;
    const page = filtered.slice(0, maxKeys);
    const nextToken = isTruncated && page.length > 0 ? encodeCursor(page[page.length - 1]!.sortKey) : undefined;

    const contentsXml = page
      .filter((i): i is Extract<(typeof page)[number], { kind: "object" }> => i.kind === "object")
      .map((m) =>
        [
          "  <Contents>",
          `    <Key>${escapeXml(m.key)}</Key>`,
          `    <LastModified>${new Date(m.createdAtMs).toISOString()}</LastModified>`,
          `    <ETag>${escapeXml(m.etag)}</ETag>`,
          `    <Size>${m.sizeBytes}</Size>`,
          "    <StorageClass>STANDARD</StorageClass>",
          "  </Contents>",
        ].join("\n"),
      )
      .join("\n");
    const cpXml = page
      .filter((i): i is Extract<(typeof page)[number], { kind: "prefix" }> => i.kind === "prefix")
      .map((p) => ["  <CommonPrefixes>", `    <Prefix>${escapeXml(p.sortKey)}</Prefix>`, "  </CommonPrefixes>"].join("\n"))
      .join("\n");

    return [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
      `  <Name>${escapeXml(bucket)}</Name>`,
      `  <Prefix>${escapeXml(prefix)}</Prefix>`,
      delimiter ? `  <Delimiter>${escapeXml(delimiter)}</Delimiter>` : "",
      continuationToken ? `  <ContinuationToken>${escapeXml(continuationToken)}</ContinuationToken>` : "",
      `  <KeyCount>${page.length}</KeyCount>`,
      `  <MaxKeys>${maxKeys}</MaxKeys>`,
      `  <IsTruncated>${isTruncated ? "true" : "false"}</IsTruncated>`,
      nextToken ? `  <NextContinuationToken>${escapeXml(nextToken)}</NextContinuationToken>` : "",
      contentsXml,
      cpXml,
      "</ListBucketResult>",
    ]
      .filter(Boolean)
      .join("\n");
  }

  private async tryEdgeRead(request: Request, url: URL): Promise<Response | null> {
    if (request.method !== "GET" && request.method !== "HEAD") return null;
    const parsed = parsePath(url.pathname);
    if (!parsed) return null;
    const { bucket, key } = parsed;

    if (key === null) {
      if (!this.getCachedBucket(bucket)) return null;
      if (request.method === "HEAD") {
        return new Response(null, { status: 200, headers: { "x-happbucket-edge-cache": "hit" } });
      }
      if (url.searchParams.has("list-type") && url.searchParams.get("list-type") !== "2") {
        return null;
      }
      const prefix = url.searchParams.get("prefix") ?? "";
      const delimiter = url.searchParams.get("delimiter") ?? undefined;
      const continuationToken = url.searchParams.get("continuation-token") ?? undefined;
      const maxKeysRaw = url.searchParams.get("max-keys");
      const maxKeys = maxKeysRaw ? Math.max(1, Math.min(1000, Number(maxKeysRaw) || 1000)) : 1000;
      const xml = this.listCachedObjects(bucket, prefix, delimiter, continuationToken, maxKeys);
      return xmlResponse(200, xml, { "x-happbucket-edge-cache": "hit" });
    }

    const manifest = this.getCachedManifest(bucket, key);
    if (!manifest) return null;

    const commonHeaders: Record<string, string> = {
      etag: manifest.etag,
      "content-type": manifest.contentType,
      "last-modified": new Date(manifest.createdAtMs).toUTCString(),
      "accept-ranges": "bytes",
      "x-amz-version-id": manifest.versionId,
      "x-happbucket-blake3": manifest.blake3Root,
      "x-happbucket-edge-cache": "hit",
    };

    if (request.method === "HEAD") {
      return new Response(null, {
        status: 200,
        headers: { ...commonHeaders, "content-length": String(manifest.sizeBytes) },
      });
    }

    const tEdge0 = Date.now();
    const masterHex = (this.env.HAPPBUCKET_MASTER_KEY ?? "").trim();
    if (!/^[0-9a-f]{64}$/i.test(masterHex)) return null;
    const masterKey = hexToBytes(masterHex);
    const dek = await unwrapDekWebCrypto(masterKey, bucket, key, manifest.wrappedDek);
    const blobs = new R2BlobDriver({ bucket: this.env.BLOBS, prefix: this.env.R2_BLOBS_PREFIX });
    const knownHeader =
      manifest.headerSalt && /^[0-9a-f]{32}$/i.test(manifest.headerSalt)
        ? {
            chunkSizeBytes: manifest.chunkSizeBytes,
            plaintextSize: manifest.sizeBytes,
            salt: hexToBytes(manifest.headerSalt),
          }
        : undefined;
    const cacheSalt = (saltHex: string) => {
      if (!knownHeader) {
        this.ctx.storage.sql.exec(
          "UPDATE manifests SET header_salt = ? WHERE bucket = ? AND key = ?",
          saltHex,
          bucket,
          key,
        );
      }
    };

    const rangeHeader = request.headers.get("range");
    if (rangeHeader) {
      const range = parseByteRange(rangeHeader, manifest.sizeBytes);
      if (!range.ok) {
        return new Response(null, { status: 416, headers: { "content-range": `bytes */${manifest.sizeBytes}` } });
      }
      const firstChunk = Math.floor(range.start / manifest.chunkSizeBytes);
      const lastChunk = Math.floor(range.end / manifest.chunkSizeBytes);
      const len = range.end - range.start + 1;
      const headers = {
        ...commonHeaders,
        "content-range": `bytes ${range.start}-${range.end}/${manifest.sizeBytes}`,
        "content-length": String(len),
      };
      if (lastChunk - firstChunk <= 1) {
        const { data: slice, saltHex } = await openChunkedRangeEdge(
          blobs,
          manifest.blobRef,
          dek,
          range.start,
          range.end,
          knownHeader,
        );
        cacheSalt(saltHex);
        return new Response(new Uint8Array(slice), {
          status: 206,
          headers: { ...headers, "x-happbucket-edge-ms": String(Date.now() - tEdge0) },
        });
      }
      const { stream, saltHex } = await openChunkedStreamEdge(
        blobs,
        manifest.blobRef,
        dek,
        range.start,
        range.end,
        knownHeader,
      );
      cacheSalt(saltHex);
      return new Response(stream, {
        status: 206,
        headers: { ...headers, "x-happbucket-edge-ms": String(Date.now() - tEdge0) },
      });
    }

    if (manifest.sizeBytes === 0) {
      return new Response(new Uint8Array(0), {
        status: 200,
        headers: { ...commonHeaders, "content-length": "0" },
      });
    }

    const totalChunks = Math.ceil(manifest.sizeBytes / manifest.chunkSizeBytes);
    if (totalChunks <= 2) {
      const { data: full, saltHex } = await openChunkedRangeEdge(
        blobs,
        manifest.blobRef,
        dek,
        0,
        manifest.sizeBytes - 1,
        knownHeader,
      );
      cacheSalt(saltHex);
      return new Response(new Uint8Array(full), {
        status: 200,
        headers: {
          ...commonHeaders,
          "content-length": String(full.byteLength),
          "x-happbucket-edge-ms": String(Date.now() - tEdge0),
        },
      });
    }

    const { stream, saltHex } = await openChunkedStreamEdge(
      blobs,
      manifest.blobRef,
      dek,
      0,
      manifest.sizeBytes - 1,
      knownHeader,
    );
    cacheSalt(saltHex);
    return new Response(stream, {
      status: 200,
      headers: {
        ...commonHeaders,
        "content-length": String(manifest.sizeBytes),
        "x-happbucket-edge-ms": String(Date.now() - tEdge0),
      },
    });
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    let phase = "init";

    try {
      // Operator revocation endpoint updates DO SQLite immediately without waking the container
      if (url.pathname === "/_cf/revoke-key" && request.method === "POST") {
        phase = "revoke-key";
        this.ensureCacheSchema();
        const body = (await request.json().catch(() => ({}))) as { keyId?: string };
        if (!body.keyId) return Response.json({ ok: false, error: "keyId required" }, { status: 400 });
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO revocations (key_id, revoked_at_ms) VALUES (?, ?)",
          body.keyId,
          Date.now(),
        );
        return Response.json({ ok: true, revokedKeyId: body.keyId });
      }

      // Zero-wake edge check for key revocation + DO SQLite/R2 read fast path
      if (!url.pathname.startsWith("/_cf/")) {
        phase = "edge-cache-check";
        const keyId = request.headers.get("x-happbucket-verified-key");
        if (keyId && this.isKeyRevoked(keyId)) {
          return xmlResponse(403, s3ErrorXml("AccessDenied", "Access key has been revoked", url.pathname));
        }
        const cachedResp = await this.tryEdgeRead(request, url).catch(() => null);
        if (cachedResp) return cachedResp;
      }

      // Wake container for mutations, operator lifecycle calls, or cache misses
      phase = "startAndWaitForPorts";
      await this.startAndWaitForPorts({
        ports: [this.defaultPort],
        cancellationOptions: {
          instanceGetTimeoutMS: 60_000,
          portReadyTimeoutMS: 120_000,
        },
      });

      phase = "containerFetch";
      const resp = await this.containerFetch(request);
      if (resp.ok && !url.pathname.startsWith("/_cf/")) {
        phase = "cache-sync";
        const parsed = parsePath(url.pathname);
        if (parsed) {
          if (request.method === "PUT" && parsed.key === null) {
            this.ensureCacheSchema();
            this.ctx.storage.sql.exec(
              "INSERT OR IGNORE INTO buckets (bucket, created_at_ms) VALUES (?, ?)",
              parsed.bucket,
              Date.now(),
            );
          } else if (
            parsed.key !== null &&
            ((request.method === "PUT" && !url.searchParams.has("partNumber")) ||
              (request.method === "POST" && url.searchParams.has("uploadId")))
          ) {
            await this.syncManifestFromContainer(parsed.bucket, parsed.key);
          } else if (
            request.method === "DELETE" &&
            parsed.key !== null &&
            !url.searchParams.has("uploadId")
          ) {
            this.ensureCacheSchema();
            this.ctx.storage.sql.exec(
              "DELETE FROM manifests WHERE bucket = ? AND key = ?",
              parsed.bucket,
              parsed.key,
            );
          } else if (request.method === "POST" && parsed.key === null && url.searchParams.has("delete")) {
            const xmlText = await resp.text();
            this.ensureCacheSchema();
            for (const deletedKey of parseDeletedXmlKeys(xmlText)) {
              this.ctx.storage.sql.exec(
                "DELETE FROM manifests WHERE bucket = ? AND key = ?",
                parsed.bucket,
                deletedKey,
              );
            }
            return new Response(xmlText, { status: resp.status, headers: resp.headers });
          } else if (request.method === "GET" || request.method === "HEAD") {
            if (parsed.key !== null) {
              await this.syncManifestFromContainer(parsed.bucket, parsed.key);
            } else {
              await this.syncBucketFromContainer(parsed.bucket);
            }
          }
        }
      }
      return resp;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`[HolochainNodeDO] error at phase=${phase}:`, msg);
      return Response.json({ ok: false, phase, error: msg, lastLifecycle: this.lastLifecycle }, { status: 500 });
    }
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);

      // Block external access to container-internal sync routes
      if (url.pathname.startsWith("/_internal/")) {
        return Response.json({ code: "route_not_found" }, { status: 404 });
      }

      // 1. Metadata-only probe without waking container
      if (url.pathname === "/_cf/node-meta") {
        const prefix = env.R2_PREFIX ?? "conductor-state";
        const pointer = await env.NODE_STATE.get(`${prefix}/current.json`);
        const pointerJson = pointer ? await pointer.json<Record<string, unknown>>() : null;
        return Response.json({ ok: true, r2Prefix: prefix, r2Pointer: pointerJson });
      }

      // 2. Operator lifecycle routes
      if (url.pathname.startsWith("/_cf/")) {
        if (!verifyOperatorSecret(request, env.OPERATOR_SECRET ?? env.AWS_SECRET_ACCESS_KEY)) {
          return Response.json({ ok: false, error: "Unauthorized" }, { status: 401 });
        }
        const node = getContainer(env.HOLOCHAIN_NODE, SINGLETON_NODE_NAME);
        if (url.pathname === "/_cf/destroy" && request.method === "POST") {
          await node.destroy();
          return Response.json({ ok: true, destroyed: true });
        }
        if (
          url.pathname === "/_cf/warm" ||
          url.pathname === "/_cf/container-health" ||
          url.pathname === "/_cf/checkpoint-and-stop" ||
          url.pathname === "/_cf/revoke-key"
        ) {
          return await node.fetch(request);
        }
        return Response.json({ code: "route_not_found" }, { status: 404 });
      }

      // 3. Zero-wake Edge SigV4 verification for all S3 traffic
      const hasBody = request.method !== "GET" && request.method !== "HEAD";
      const bodyBytes = hasBody ? new Uint8Array(await request.arrayBuffer()) : new Uint8Array(0);
      const verdict = await verifySigV4Edge({
        method: request.method,
        url,
        headers: request.headers,
        body: bodyBytes,
        credentials: resolveS3Credentials(env),
      });

      if (!verdict.ok) {
        return xmlResponse(403, s3ErrorXml(verdict.code, verdict.message, url.pathname));
      }

      const node = getContainer(env.HOLOCHAIN_NODE, SINGLETON_NODE_NAME);
      const headers = new Headers(request.headers);
      headers.set("x-happbucket-verified-key", verdict.accessKeyId);
      headers.set("x-happbucket-forwarded-host", url.host);
      const forwarded = new Request(request.url, {
        method: request.method,
        headers,
        body: hasBody ? bodyBytes : undefined,
      });
      return await node.fetch(forwarded);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error("[Worker] unhandled error:", msg);
      return Response.json({ ok: false, phase: "worker", error: msg }, { status: 500 });
    }
  },
};
