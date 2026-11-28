import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const DEFAULT_MAX_SKEW_SECONDS = 15 * 60; // 15 minutes
export const MAX_PRESIGN_EXPIRES_SECONDS = 7 * 24 * 60 * 60; // 7 days

export interface S3Credential {
  accessKeyId: string;
  secretAccessKey: string;
  grantTag?: string;
  active?: boolean;
}

export interface SigV4VerificationContext {
  method: string;
  url: URL;
  headers: Headers;
  body: Uint8Array;
  nowMs?: number;
  maxSkewSeconds?: number;
  expectedService?: string;
  trustForwardedHost?: boolean;
  resolveCredential: (accessKeyId: string) => Promise<S3Credential | null> | S3Credential | null;
  isRevoked?: (accessKeyId: string, grantTag?: string) => Promise<boolean> | boolean;
}

export type SigV4VerifyResult =
  | {
      ok: true;
      mode: "header" | "presigned";
      accessKeyId: string;
      region: string;
      service: string;
      grantTag?: string;
      decodedBody?: Uint8Array;
    }
  | {
      ok: false;
      code:
        | "AccessDenied"
        | "SignatureDoesNotMatch"
        | "RequestTimeTooSkewed"
        | "AuthorizationHeaderMalformed"
        | "InvalidAccessKeyId"
        | "ExpiredToken";
      message: string;
    };

export function encodeRfc3986(str: string): string {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

export function sha256Hex(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function hmacRaw(key: Uint8Array | string, data: string): Uint8Array {
  return new Uint8Array(createHmac("sha256", key).update(data, "utf8").digest());
}

function hmacHex(key: Uint8Array | string, data: string): string {
  return createHmac("sha256", key).update(data, "utf8").digest("hex");
}

function constantTimeHexEqual(aHex: string, bHex: string): boolean {
  if (aHex.length !== bHex.length || !/^[0-9a-f]+$/i.test(aHex) || !/^[0-9a-f]+$/i.test(bHex)) {
    return false;
  }
  const a = Buffer.from(aHex.toLowerCase(), "hex");
  const b = Buffer.from(bHex.toLowerCase(), "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Parse ISO 8601 basic UTC date `YYYYMMDDTHHMMSSZ` into epoch milliseconds.
 */
export function parseAmzDateMs(amzDate: string): number | null {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(amzDate);
  if (!m) return null;
  const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.000Z`;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

export function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
  const dateStamp = iso.slice(0, 10).replace(/-/g, "");
  const timePart = iso.slice(11, 19).replace(/:/g, "");
  return { amzDate: `${dateStamp}T${timePart}Z`, dateStamp };
}

export function canonicalizeUri(pathname: string): string {
  if (!pathname || pathname === "/") return "/";
  const segments = pathname.split("/");
  return segments
    .map((seg) => {
      try {
        return encodeRfc3986(decodeURIComponent(seg));
      } catch {
        return encodeRfc3986(seg);
      }
    })
    .join("/");
}

export function canonicalizeQuery(
  searchParams: URLSearchParams,
  excludeKeys: Set<string> = new Set(),
): string {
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
  trustForwardedHost = false,
): { canonicalHeaders: string; signedHeadersStr: string } | null {
  const normalized = signedHeaderNames.map((h) => h.trim().toLowerCase()).filter(Boolean);
  const uniqueSorted = Array.from(new Set(normalized)).sort();
  if (uniqueSorted.length !== normalized.length) {
    return null;
  }

  let canonicalHeaders = "";
  for (const name of uniqueSorted) {
    let val =
      name === "host" && trustForwardedHost
        ? (headers.get("x-happbucket-forwarded-host") ??
            headers.get("x-forwarded-host") ??
            headers.get(name))
        : headers.get(name);
    if (val === null && name === "host") {
      val = fallbackHost;
    }
    if (val === null) {
      return null;
    }
    const collapsed = val.trim().replace(/\s+/g, " ");
    canonicalHeaders += `${name}:${collapsed}\n`;
  }

  return {
    canonicalHeaders,
    signedHeadersStr: uniqueSorted.join(";"),
  };
}

export function deriveSigningKey(
  secretAccessKey: string,
  dateStamp: string,
  region: string,
  service: string,
): Uint8Array {
  const kDate = hmacRaw(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacRaw(kDate, region);
  const kService = hmacRaw(kRegion, service);
  return hmacRaw(kService, "aws4_request");
}

function computeSignature(input: {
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
}): string {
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
    sha256Hex(canonicalRequest),
  ].join("\n");

  const signingKey = deriveSigningKey(
    input.secretAccessKey,
    input.dateStamp,
    input.region,
    input.service,
  );
  return hmacHex(signingKey, stringToSign);
}

/**
 * Verify an incoming HTTP request using AWS SigV4 (Authorization header OR presigned query string).
 */
export async function verifySigV4Request(
  ctx: SigV4VerificationContext,
): Promise<SigV4VerifyResult> {
  const nowMs = ctx.nowMs ?? Date.now();
  const maxSkewMs = (ctx.maxSkewSeconds ?? DEFAULT_MAX_SKEW_SECONDS) * 1000;
  const expectedService = ctx.expectedService ?? "s3";

  const hasPresigned =
    ctx.url.searchParams.has("X-Amz-Algorithm") ||
    ctx.url.searchParams.has("X-Amz-Signature");

  if (hasPresigned) {
    return verifyPresignedSigV4(ctx, nowMs, maxSkewMs, expectedService);
  }
  return verifyHeaderSigV4(ctx, nowMs, maxSkewMs, expectedService);
}

async function verifyHeaderSigV4(
  ctx: SigV4VerificationContext,
  nowMs: number,
  maxSkewMs: number,
  expectedService: string,
): Promise<SigV4VerifyResult> {
  const authHeader = ctx.headers.get("authorization");
  if (!authHeader) {
    return { ok: false, code: "AccessDenied", message: "Missing Authorization header" };
  }

  const match =
    /^AWS4-HMAC-SHA256\s+Credential=([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-fA-F]{64})$/.exec(
      authHeader.trim(),
    );
  if (!match) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "Malformed AWS4-HMAC-SHA256 Authorization header",
    };
  }

  const [, accessKeyId, dateStamp, region, service, signedHeadersRaw, providedSig] = match;
  if (service !== expectedService) {
    return {
      ok: false,
      code: "SignatureDoesNotMatch",
      message: `Unexpected credential service ${service}`,
    };
  }

  const amzDate = ctx.headers.get("x-amz-date");
  if (!amzDate) {
    return {
      ok: false,
      code: "AccessDenied",
      message: "Missing x-amz-date header",
    };
  }
  const reqMs = parseAmzDateMs(amzDate);
  if (reqMs === null) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "Invalid x-amz-date format",
    };
  }
  if (!amzDate.startsWith(dateStamp)) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "Credential date does not match x-amz-date",
    };
  }
  if (Math.abs(nowMs - reqMs) > maxSkewMs) {
    return {
      ok: false,
      code: "RequestTimeTooSkewed",
      message: "Request timestamp outside allowed clock skew window",
    };
  }

  const signedHeaderNames = signedHeadersRaw.split(";");
  if (!signedHeaderNames.includes("host")) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "SignedHeaders must include host",
    };
  }

  const canonicalHdrs = canonicalizeHeaders(
    ctx.headers,
    signedHeaderNames,
    ctx.url.host,
    ctx.trustForwardedHost,
  );
  if (!canonicalHdrs) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "SignedHeaders references missing or duplicate header",
    };
  }

  const contentShaHeader = ctx.headers.get("x-amz-content-sha256");
  const isStreamingPayload = contentShaHeader === "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
  const actualBodySha = isStreamingPayload ? "" : sha256Hex(ctx.body);
  let payloadHash: string;
  if (contentShaHeader === "UNSIGNED-PAYLOAD") {
    payloadHash = "UNSIGNED-PAYLOAD";
  } else if (isStreamingPayload) {
    payloadHash = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
  } else if (contentShaHeader !== null) {
    if (!constantTimeHexEqual(contentShaHeader, actualBodySha)) {
      return {
        ok: false,
        code: "SignatureDoesNotMatch",
        message: "x-amz-content-sha256 does not match request body",
      };
    }
    payloadHash = contentShaHeader.toLowerCase();
  } else {
    payloadHash = actualBodySha;
  }

  const cred = await ctx.resolveCredential(accessKeyId);
  if (!cred || cred.active === false) {
    return {
      ok: false,
      code: "InvalidAccessKeyId",
      message: "Unknown or inactive access key",
    };
  }
  if (ctx.isRevoked && (await ctx.isRevoked(accessKeyId, cred.grantTag))) {
    return {
      ok: false,
      code: "AccessDenied",
      message: "Access key or capability grant has been revoked",
    };
  }

  const expectedSig = computeSignature({
    method: ctx.method,
    canonicalUri: canonicalizeUri(ctx.url.pathname),
    canonicalQuery: canonicalizeQuery(ctx.url.searchParams),
    canonicalHeaders: canonicalHdrs.canonicalHeaders,
    signedHeaders: canonicalHdrs.signedHeadersStr,
    payloadHash,
    amzDate,
    dateStamp,
    region,
    service,
    secretAccessKey: cred.secretAccessKey,
  });

  if (!constantTimeHexEqual(providedSig, expectedSig)) {
    return {
      ok: false,
      code: "SignatureDoesNotMatch",
      message: "The request signature we calculated does not match the signature you provided",
    };
  }

  let decodedBody: Uint8Array | undefined;
  if (isStreamingPayload) {
    const streamed = verifyAndDecodeAwsChunked({
      body: ctx.body,
      seedSignature: expectedSig,
      amzDate,
      scope: `${dateStamp}/${region}/${service}/aws4_request`,
      signingKey: deriveSigningKey(cred.secretAccessKey, dateStamp, region, service),
      expectedDecodedLengthHeader: ctx.headers.get("x-amz-decoded-content-length"),
    });
    if (!streamed.ok) {
      return streamed;
    }
    decodedBody = streamed.decodedBody;
  }

  return {
    ok: true,
    mode: "header",
    accessKeyId,
    region,
    service,
    grantTag: cred.grantTag,
    ...(decodedBody !== undefined ? { decodedBody } : {}),
  };
}

const EMPTY_PAYLOAD_SHA256 = sha256Hex(new Uint8Array(0));

function findCrLf(buf: Uint8Array, from: number): number {
  for (let i = from; i < buf.byteLength - 1; i++) {
    if (buf[i] === 0x0d && buf[i + 1] === 0x0a) return i;
  }
  return -1;
}

function verifyAndDecodeAwsChunked(input: {
  body: Uint8Array;
  seedSignature: string;
  amzDate: string;
  scope: string;
  signingKey: Uint8Array;
  expectedDecodedLengthHeader: string | null;
}):
  | { ok: true; decodedBody: Uint8Array }
  | { ok: false; code: "SignatureDoesNotMatch" | "AuthorizationHeaderMalformed"; message: string } {
  const { body } = input;
  const chunks: Uint8Array[] = [];
  let totalDecoded = 0;
  let prevSig = input.seedSignature.toLowerCase();
  let pos = 0;
  let sawTerminator = false;

  while (pos < body.byteLength) {
    const lineEnd = findCrLf(body, pos);
    if (lineEnd === -1) {
      return {
        ok: false,
        code: "AuthorizationHeaderMalformed",
        message: "Malformed aws-chunked header line",
      };
    }
    const headerLine = new TextDecoder().decode(body.subarray(pos, lineEnd));
    pos = lineEnd + 2;

    const match = /^([0-9a-fA-F]+)(?:;.*?)?;chunk-signature=([0-9a-fA-F]{64})$/.exec(headerLine) ??
      /^([0-9a-fA-F]+);chunk-signature=([0-9a-fA-F]{64})(?:;.*)?$/.exec(headerLine);
    if (!match) {
      return {
        ok: false,
        code: "AuthorizationHeaderMalformed",
        message: "Invalid aws-chunked chunk metadata line",
      };
    }

    const chunkLen = Number.parseInt(match[1], 16);
    const providedChunkSig = match[2];
    if (!Number.isSafeInteger(chunkLen) || chunkLen < 0) {
      return {
        ok: false,
        code: "AuthorizationHeaderMalformed",
        message: "Invalid aws-chunked chunk size",
      };
    }

    if (pos + chunkLen + 2 > body.byteLength) {
      return {
        ok: false,
        code: "AuthorizationHeaderMalformed",
        message: "Truncated aws-chunked payload",
      };
    }

    const chunkData = body.subarray(pos, pos + chunkLen);
    if (body[pos + chunkLen] !== 0x0d || body[pos + chunkLen + 1] !== 0x0a) {
      return {
        ok: false,
        code: "AuthorizationHeaderMalformed",
        message: "Missing CRLF after aws-chunked chunk data",
      };
    }
    pos += chunkLen + 2;

    const stringToSign = [
      "AWS4-HMAC-SHA256-PAYLOAD",
      input.amzDate,
      input.scope,
      prevSig,
      EMPTY_PAYLOAD_SHA256,
      sha256Hex(chunkData),
    ].join("\n");
    const expectedChunkSig = hmacHex(input.signingKey, stringToSign);
    if (!constantTimeHexEqual(providedChunkSig, expectedChunkSig)) {
      return {
        ok: false,
        code: "SignatureDoesNotMatch",
        message: "aws-chunked chunk signature mismatch",
      };
    }
    prevSig = expectedChunkSig;

    if (chunkLen === 0) {
      sawTerminator = true;
      break;
    }
    chunks.push(chunkData);
    totalDecoded += chunkLen;
  }

  if (!sawTerminator) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "Missing terminating 0-length aws-chunked frame",
    };
  }

  if (input.expectedDecodedLengthHeader !== null) {
    const expectedLen = Number(input.expectedDecodedLengthHeader);
    if (!Number.isInteger(expectedLen) || expectedLen !== totalDecoded) {
      return {
        ok: false,
        code: "AuthorizationHeaderMalformed",
        message: "x-amz-decoded-content-length does not match decoded payload size",
      };
    }
  }

  const decodedBody = new Uint8Array(totalDecoded);
  let offset = 0;
  for (const c of chunks) {
    decodedBody.set(c, offset);
    offset += c.byteLength;
  }
  return { ok: true, decodedBody };
}

async function verifyPresignedSigV4(
  ctx: SigV4VerificationContext,
  nowMs: number,
  maxSkewMs: number,
  expectedService: string,
): Promise<SigV4VerifyResult> {
  const params = ctx.url.searchParams;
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
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "Missing or invalid presigned SigV4 query parameters",
    };
  }

  const credMatch = /^([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request$/.exec(credential);
  if (!credMatch) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "Invalid X-Amz-Credential scope",
    };
  }
  const [, accessKeyId, dateStamp, region, service] = credMatch;
  if (service !== expectedService) {
    return {
      ok: false,
      code: "SignatureDoesNotMatch",
      message: `Unexpected presigned service ${service}`,
    };
  }

  const reqMs = parseAmzDateMs(amzDate);
  if (reqMs === null || !amzDate.startsWith(dateStamp)) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "Invalid X-Amz-Date",
    };
  }

  const expiresSec = Number(expiresRaw);
  if (
    !Number.isInteger(expiresSec) ||
    expiresSec < 1 ||
    expiresSec > MAX_PRESIGN_EXPIRES_SECONDS
  ) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "Invalid X-Amz-Expires",
    };
  }

  if (reqMs - nowMs > maxSkewMs) {
    return {
      ok: false,
      code: "RequestTimeTooSkewed",
      message: "Presigned URL timestamp is too far in the future",
    };
  }

  if (nowMs > reqMs + expiresSec * 1000) {
    return {
      ok: false,
      code: "ExpiredToken",
      message: "Presigned URL has expired",
    };
  }

  const signedHeaderNames = signedHeadersRaw.split(";");
  if (!signedHeaderNames.includes("host")) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "X-Amz-SignedHeaders must include host",
    };
  }

  const canonicalHdrs = canonicalizeHeaders(
    ctx.headers,
    signedHeaderNames,
    ctx.url.host,
    ctx.trustForwardedHost,
  );
  if (!canonicalHdrs) {
    return {
      ok: false,
      code: "AuthorizationHeaderMalformed",
      message: "X-Amz-SignedHeaders references missing or duplicate header",
    };
  }

  const cred = await ctx.resolveCredential(accessKeyId);
  if (!cred || cred.active === false) {
    return {
      ok: false,
      code: "InvalidAccessKeyId",
      message: "Unknown or inactive access key",
    };
  }
  if (ctx.isRevoked && (await ctx.isRevoked(accessKeyId, cred.grantTag))) {
    return {
      ok: false,
      code: "AccessDenied",
      message: "Access key or capability grant has been revoked",
    };
  }

  const expectedSig = computeSignature({
    method: ctx.method,
    canonicalUri: canonicalizeUri(ctx.url.pathname),
    canonicalQuery: canonicalizeQuery(params, new Set(["X-Amz-Signature"])),
    canonicalHeaders: canonicalHdrs.canonicalHeaders,
    signedHeaders: canonicalHdrs.signedHeadersStr,
    payloadHash: "UNSIGNED-PAYLOAD",
    amzDate,
    dateStamp,
    region,
    service,
    secretAccessKey: cred.secretAccessKey,
  });

  if (!constantTimeHexEqual(providedSig, expectedSig)) {
    return {
      ok: false,
      code: "SignatureDoesNotMatch",
      message: "Presigned signature mismatch",
    };
  }

  return {
    ok: true,
    mode: "presigned",
    accessKeyId,
    region,
    service,
    grantTag: cred.grantTag,
  };
}

/**
 * Helper to sign an outgoing HTTP request with AWS SigV4 Authorization headers.
 */
export function signSigV4Headers(input: {
  method: string;
  url: string | URL;
  headers?: Record<string, string>;
  body?: Uint8Array;
  accessKeyId: string;
  secretAccessKey: string;
  region?: string;
  service?: string;
  date?: Date;
  unsignedPayload?: boolean;
}): Headers {
  const url = typeof input.url === "string" ? new URL(input.url) : input.url;
  const region = input.region ?? "us-east-1";
  const service = input.service ?? "s3";
  const { amzDate, dateStamp } = formatAmzDate(input.date ?? new Date());
  const body = input.body ?? new Uint8Array(0);
  const payloadHash = input.unsignedPayload ? "UNSIGNED-PAYLOAD" : sha256Hex(body);

  const headers = new Headers(input.headers);
  if (!headers.has("host")) headers.set("host", url.host);
  headers.set("x-amz-date", amzDate);
  headers.set("x-amz-content-sha256", payloadHash);

  const signedHeaderNames = Array.from(headers.keys())
    .map((k) => k.toLowerCase())
    .filter((k) => k === "host" || k.startsWith("x-amz-") || k === "content-type")
    .sort();

  const canonicalHdrs = canonicalizeHeaders(headers, signedHeaderNames, url.host);
  if (!canonicalHdrs) {
    throw new Error("Failed to canonicalize headers for signing");
  }

  const signature = computeSignature({
    method: input.method,
    canonicalUri: canonicalizeUri(url.pathname),
    canonicalQuery: canonicalizeQuery(url.searchParams),
    canonicalHeaders: canonicalHdrs.canonicalHeaders,
    signedHeaders: canonicalHdrs.signedHeadersStr,
    payloadHash,
    amzDate,
    dateStamp,
    region,
    service,
    secretAccessKey: input.secretAccessKey,
  });

  const scope = `${dateStamp}/${region}/${service}/aws4_request`;
  headers.set(
    "authorization",
    `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${scope}, SignedHeaders=${canonicalHdrs.signedHeadersStr}, Signature=${signature}`,
  );
  return headers;
}

/**
 * Create an S3 SigV4 presigned URL (compatible with `createSignedReadUrl`).
 */
export function createSignedReadUrl(input: {
  baseUrl: string;
  bucket: string;
  key: string;
  accessKeyId: string;
  secretAccessKey: string;
  expiresInSeconds?: number;
  region?: string;
  service?: string;
  method?: string;
  date?: Date;
}): string {
  const region = input.region ?? "us-east-1";
  const service = input.service ?? "s3";
  const expiresInSeconds = input.expiresInSeconds ?? 900;
  const { amzDate, dateStamp } = formatAmzDate(input.date ?? new Date());
  const encodedKey = input.key
    .split("/")
    .map((s) => encodeRfc3986(s))
    .join("/");
  const url = new URL(`${input.baseUrl.replace(/\/+$/, "")}/${input.bucket}/${encodedKey}`);
  const scope = `${dateStamp}/${region}/${service}/aws4_request`;

  url.searchParams.set("X-Amz-Algorithm", "AWS4-HMAC-SHA256");
  url.searchParams.set("X-Amz-Credential", `${input.accessKeyId}/${scope}`);
  url.searchParams.set("X-Amz-Date", amzDate);
  url.searchParams.set("X-Amz-Expires", String(expiresInSeconds));
  url.searchParams.set("X-Amz-SignedHeaders", "host");

  const headers = new Headers({ host: url.host });
  const canonicalHdrs = canonicalizeHeaders(headers, ["host"], url.host)!;

  const signature = computeSignature({
    method: input.method ?? "GET",
    canonicalUri: canonicalizeUri(url.pathname),
    canonicalQuery: canonicalizeQuery(url.searchParams),
    canonicalHeaders: canonicalHdrs.canonicalHeaders,
    signedHeaders: canonicalHdrs.signedHeadersStr,
    payloadHash: "UNSIGNED-PAYLOAD",
    amzDate,
    dateStamp,
    region,
    service,
    secretAccessKey: input.secretAccessKey,
  });

  url.searchParams.set("X-Amz-Signature", signature);
  return url.toString();
}
