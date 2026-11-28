import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import { blake3Hex } from "../crypto/blake3";
import {
  DEFAULT_CHUNK_SIZE_BYTES,
  openChunkedObject,
  openChunkedRange,
  sealChunkedObject,
} from "../crypto/chunked-aead";
import { encodeContinuationToken } from "../manifest/memory";
import type { ManifestStore, ObjectManifestRecord } from "../manifest/store";
import type { BlobDriver } from "../storage/driver";
import { type S3Credential, verifySigV4Request } from "./sigv4";
import {
  bucketLocationXml,
  completeMultipartUploadXml,
  deleteObjectsXml,
  initiateMultipartUploadXml,
  listObjectsV1Xml,
  listObjectsV2Xml,
  parseCompleteMultipartParts,
  parseDeleteObjectsRequest,
  s3ErrorXml,
} from "./xml";

export interface S3GatewayConfig {
  manifestStore: ManifestStore;
  blobDriver: BlobDriver;
  credentials: S3Credential[] | ((accessKeyId: string) => Promise<S3Credential | null> | S3Credential | null);
  masterKey: Uint8Array;
  chunkSizeBytes?: number;
  maxSkewSeconds?: number;
  trustForwardedHost?: boolean;
  nowMs?: () => number;
}

function xmlResponse(status: number, body: string, headers: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": "application/xml; charset=utf-8",
      ...headers,
    },
  });
}

function errorResponse(status: number, code: string, message: string, resource = ""): Response {
  return xmlResponse(status, s3ErrorXml(code, message, resource));
}

function isValidBucketName(bucket: string): boolean {
  if (bucket.length < 3 || bucket.length > 63) return false;
  if (!/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(bucket)) return false;
  if (bucket.includes("..")) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bucket)) return false;
  return true;
}

function isValidObjectKey(key: string): boolean {
  if (!key || Buffer.byteLength(key, "utf8") > 1024) return false;
  if (key.startsWith("/") || key.includes("\0")) return false;
  if (key.split("/").some((s) => s === "..")) return false;
  return true;
}

function parsePath(pathname: string): { bucket: string; key: string | null } | null {
  const trimmed = pathname.startsWith("/") ? pathname.slice(1) : pathname;
  if (!trimmed) return null;
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx === -1) {
    return { bucket: decodeURIComponent(trimmed), key: null };
  }
  const bucket = decodeURIComponent(trimmed.slice(0, slashIdx));
  const rawKey = trimmed.slice(slashIdx + 1);
  if (rawKey.length === 0) {
    return { bucket, key: null };
  }
  const key = rawKey
    .split("/")
    .map((seg) => decodeURIComponent(seg))
    .join("/");
  return { bucket, key };
}

function deriveWrapKey(masterKey: Uint8Array, bucket: string, key: string): Uint8Array {
  const salt = Buffer.from(`happbucket-wrap:${bucket}/${key}`, "utf8");
  const info = Buffer.from("happbucket-dek-wrap-v1", "utf8");
  return new Uint8Array(hkdfSync("sha256", masterKey, salt, info, 32));
}

function wrapDek(masterKey: Uint8Array, bucket: string, key: string, dek: Uint8Array): string {
  const wrapKey = deriveWrapKey(masterKey, bucket, key);
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", wrapKey, nonce);
  cipher.setAAD(Buffer.from(`${bucket}/${key}`, "utf8"));
  const enc = Buffer.concat([cipher.update(dek), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${nonce.toString("base64")}:${Buffer.concat([enc, tag]).toString("base64")}`;
}

function unwrapDek(masterKey: Uint8Array, bucket: string, key: string, wrapped: string): Uint8Array {
  const parts = wrapped.split(":");
  if (parts.length !== 3 || parts[0] !== "v1") {
    throw new Error("Unsupported wrapped_dek format");
  }
  const nonce = Buffer.from(parts[1], "base64");
  const payload = Buffer.from(parts[2], "base64");
  if (payload.byteLength < 16) {
    throw new Error("Corrupt wrapped_dek payload");
  }
  const ct = payload.subarray(0, payload.byteLength - 16);
  const tag = payload.subarray(payload.byteLength - 16);

  const wrapKey = deriveWrapKey(masterKey, bucket, key);
  const decipher = createDecipheriv("aes-256-gcm", wrapKey, nonce);
  decipher.setAAD(Buffer.from(`${bucket}/${key}`, "utf8"));
  decipher.setAuthTag(tag);
  return new Uint8Array(Buffer.concat([decipher.update(ct), decipher.final()]));
}

function parseByteRange(
  rangeHeader: string,
  totalSize: number,
): { ok: true; start: number; end: number } | { ok: false } {
  const match = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim());
  if (!match) return { ok: false };
  const [, startStr, endStr] = match;
  if (!startStr && !endStr) return { ok: false };
  if (totalSize === 0) return { ok: false };

  let start: number;
  let end: number;
  if (!startStr) {
    const suffixLen = Number(endStr);
    if (!Number.isInteger(suffixLen) || suffixLen <= 0) return { ok: false };
    start = Math.max(0, totalSize - suffixLen);
    end = totalSize - 1;
  } else if (!endStr) {
    start = Number(startStr);
    end = totalSize - 1;
  } else {
    start = Number(startStr);
    end = Math.min(totalSize - 1, Number(endStr));
  }

  if (
    !Number.isInteger(start) ||
    !Number.isInteger(end) ||
    start < 0 ||
    start >= totalSize ||
    end < start
  ) {
    return { ok: false };
  }
  return { ok: true, start, end };
}

function normalizeEtag(etag: string): string {
  return etag.trim().replace(/^"|"$/g, "");
}

function md5Hex(data: Uint8Array): string {
  return createHash("md5").update(data).digest("hex");
}

function md5Base64(data: Uint8Array): string {
  return createHash("md5").update(data).digest("base64");
}

function verifyContentMd5(headers: Headers, payload: Uint8Array, resource: string): Response | null {
  const expected = headers.get("content-md5");
  if (!expected) return null;
  if (md5Base64(payload) !== expected.trim()) {
    return errorResponse(
      400,
      "BadDigest",
      "The Content-MD5 you specified did not match what we received.",
      resource,
    );
  }
  return null;
}

function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function createS3Router(config: S3GatewayConfig): (req: Request) => Promise<Response> {
  if (config.masterKey.byteLength !== 32) {
    throw new Error(`masterKey must be 32 bytes, got ${config.masterKey.byteLength}`);
  }
  const chunkSizeBytes = config.chunkSizeBytes ?? DEFAULT_CHUNK_SIZE_BYTES;
  const resolveCredential =
    typeof config.credentials === "function"
      ? config.credentials
      : (accessKeyId: string) =>
          (config.credentials as S3Credential[]).find((c) => c.accessKeyId === accessKeyId) ?? null;

  async function sealAndAnchorObject(input: {
    bucket: string;
    key: string;
    body: Uint8Array;
    contentType: string;
    etag: string;
  }): Promise<ObjectManifestRecord> {
    const existing = await config.manifestStore.getManifest(input.bucket, input.key);
    const dek = new Uint8Array(randomBytes(32));
    const sealed = sealChunkedObject(input.body, dek, { chunkSizeBytes });
    const blake3Root = blake3Hex(input.body);
    const versionId = crypto.randomUUID().replace(/-/g, "");
    const blobRef = `blob://${sealed.ciphertextSha256}-${versionId}`;
    const wrappedDek = wrapDek(config.masterKey, input.bucket, input.key, dek);

    await config.blobDriver.put(blobRef, sealed.ciphertext);

    const manifest: ObjectManifestRecord = {
      bucket: input.bucket,
      key: input.key,
      versionId,
      etag: input.etag,
      sizeBytes: input.body.byteLength,
      plaintextSha256: sealed.plaintextSha256,
      blake3Root,
      contentType: input.contentType,
      blobRef,
      chunkSizeBytes,
      wrappedDek,
      createdAtMs: config.nowMs ? config.nowMs() : Date.now(),
    };

    try {
      await config.manifestStore.putManifest(manifest);
    } catch (err) {
      await config.blobDriver.delete(blobRef);
      throw err;
    }

    if (existing && existing.blobRef !== blobRef) {
      await config.blobDriver.delete(existing.blobRef);
    }

    return manifest;
  }

  return async function handleRequest(req: Request): Promise<Response> {
    const url = new URL(req.url);
    try {
      return await dispatchRequest(req, url);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return errorResponse(500, "InternalError", message, url.pathname);
    }
  };

  async function dispatchRequest(req: Request, url: URL): Promise<Response> {
    const body = new Uint8Array(await req.arrayBuffer());

    const auth = await verifySigV4Request({
      method: req.method,
      url,
      headers: req.headers,
      body,
      nowMs: config.nowMs?.(),
      maxSkewSeconds: config.maxSkewSeconds,
      trustForwardedHost: config.trustForwardedHost,
      resolveCredential,
      isRevoked: (keyId, grantTag) =>
        config.manifestStore.isGrantRevoked({ keyId, grantTag }),
    });

    if (!auth.ok) {
      return errorResponse(403, auth.code, auth.message, url.pathname);
    }

    const requestBody = auth.decodedBody ?? body;

    const parsed = parsePath(url.pathname);
    if (!parsed) {
      return errorResponse(400, "InvalidURI", "Bucket name required in path", url.pathname);
    }
    const { bucket, key } = parsed;

    if (!isValidBucketName(bucket)) {
      return errorResponse(400, "InvalidBucketName", `Invalid bucket name: ${bucket}`, url.pathname);
    }

    // Bucket-level operations
    if (key === null) {
      if (req.method === "PUT") {
        await config.manifestStore.createBucket(bucket);
        return new Response(null, {
          status: 200,
          headers: { location: `/${bucket}` },
        });
      }

      const bucketRec = await config.manifestStore.getBucket(bucket);
      if (!bucketRec) {
        return errorResponse(404, "NoSuchBucket", `The specified bucket does not exist`, url.pathname);
      }

      if (req.method === "HEAD") {
        return new Response(null, { status: 200 });
      }

      if (req.method === "GET") {
        if (url.searchParams.has("location")) {
          return xmlResponse(200, bucketLocationXml(auth.region));
        }
        const listType = url.searchParams.get("list-type");
        if (listType !== null && listType !== "2") {
          return errorResponse(400, "InvalidArgument", "Only list-type=2 or ListObjects v1 is supported", url.pathname);
        }
        const encodingRaw = url.searchParams.get("encoding-type");
        if (encodingRaw !== null && encodingRaw !== "url") {
          return errorResponse(400, "InvalidArgument", `Invalid EncodingType: ${encodingRaw}`, url.pathname);
        }
        const encodingType = encodingRaw === "url" ? ("url" as const) : undefined;
        const prefix = url.searchParams.get("prefix") ?? "";
        const delimiterRaw = url.searchParams.get("delimiter");
        const delimiter = delimiterRaw && delimiterRaw.length > 0 ? delimiterRaw : undefined;
        const maxKeysRaw = url.searchParams.get("max-keys");
        const maxKeys = maxKeysRaw ? Math.max(1, Math.min(1000, Number(maxKeysRaw) || 1000)) : 1000;

        if (listType === "2") {
          const continuationToken = url.searchParams.get("continuation-token") ?? undefined;
          try {
            const result = await config.manifestStore.listManifests({
              bucket,
              prefix,
              delimiter,
              continuationToken,
              maxKeys,
            });
            return xmlResponse(
              200,
              listObjectsV2Xml(result, { maxKeys, continuationToken, encodingType }),
            );
          } catch (err) {
            return errorResponse(400, "InvalidArgument", (err as Error).message, url.pathname);
          }
        }

        // ListObjects v1 (uses `marker` / `NextMarker`)
        const marker = url.searchParams.get("marker") ?? undefined;
        const continuationToken = marker
          ? marker.startsWith("hb1:")
            ? marker
            : encodeContinuationToken(marker)
          : undefined;
        try {
          const result = await config.manifestStore.listManifests({
            bucket,
            prefix,
            delimiter,
            continuationToken,
            maxKeys,
          });
          let nextMarker: string | undefined;
          if (result.isTruncated) {
            const lastManifest = result.manifests[result.manifests.length - 1]?.key;
            const lastPrefix = result.commonPrefixes[result.commonPrefixes.length - 1];
            nextMarker =
              lastManifest && lastPrefix
                ? lastManifest > lastPrefix
                  ? lastManifest
                  : lastPrefix
                : lastManifest ?? lastPrefix;
          }
          return xmlResponse(
            200,
            listObjectsV1Xml(result, { maxKeys, marker, nextMarker, encodingType }),
          );
        } catch (err) {
          return errorResponse(400, "InvalidArgument", (err as Error).message, url.pathname);
        }
      }

      if (req.method === "POST" && url.searchParams.has("delete")) {
        const md5Err = verifyContentMd5(req.headers, requestBody, url.pathname);
        if (md5Err) return md5Err;
        const { keys, quiet } = parseDeleteObjectsRequest(new TextDecoder().decode(requestBody));
        const deleted: string[] = [];
        for (const targetKey of keys) {
          if (!isValidObjectKey(targetKey)) continue;
          const manifest = await config.manifestStore.getManifest(bucket, targetKey);
          const retired = await config.manifestStore.retireManifest(bucket, targetKey);
          if (retired && manifest) {
            await config.blobDriver.delete(manifest.blobRef);
          }
          if (!quiet) {
            deleted.push(targetKey);
          }
        }
        return xmlResponse(200, deleteObjectsXml(deleted));
      }

      return errorResponse(405, "MethodNotAllowed", `Method ${req.method} not allowed on bucket`, url.pathname);
    }

    // Object-level operations
    if (!isValidObjectKey(key)) {
      return errorResponse(400, "InvalidObjectName", `Invalid object key`, url.pathname);
    }

    // Ensure bucket exists (except auto-checking NoSuchBucket)
    const bucketRec = await config.manifestStore.getBucket(bucket);
    if (!bucketRec) {
      return errorResponse(404, "NoSuchBucket", `The specified bucket does not exist`, url.pathname);
    }

    // Multipart initiate: POST /<bucket>/<key>?uploads
    if (req.method === "POST" && url.searchParams.has("uploads")) {
      const contentType = req.headers.get("content-type") ?? "application/octet-stream";
      const session = await config.manifestStore.createMultipartUpload(bucket, key, contentType);
      return xmlResponse(200, initiateMultipartUploadXml(bucket, key, session.uploadId));
    }

    // Multipart upload part: PUT /<bucket>/<key>?partNumber=N&uploadId=ID
    if (req.method === "PUT" && url.searchParams.has("partNumber") && url.searchParams.has("uploadId")) {
      const md5Err = verifyContentMd5(req.headers, requestBody, url.pathname);
      if (md5Err) return md5Err;
      const uploadId = url.searchParams.get("uploadId")!;
      const partNumber = Number(url.searchParams.get("partNumber"));
      const session = await config.manifestStore.getMultipartUpload(uploadId);
      if (!session || session.bucket !== bucket || session.key !== key) {
        return errorResponse(404, "NoSuchUpload", "The specified multipart upload does not exist", url.pathname);
      }
      if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > 10_000) {
        return errorResponse(400, "InvalidArgument", "Part number must be an integer between 1 and 10000", url.pathname);
      }
      const etag = `"${md5Hex(requestBody)}"`;
      await config.manifestStore.putMultipartPart({
        uploadId,
        partNumber,
        etag,
        sha256: sha256Hex(requestBody),
        sizeBytes: requestBody.byteLength,
        data: requestBody,
      });
      return new Response(null, {
        status: 200,
        headers: { etag },
      });
    }

    // Multipart complete: POST /<bucket>/<key>?uploadId=ID
    if (req.method === "POST" && url.searchParams.has("uploadId")) {
      const uploadId = url.searchParams.get("uploadId")!;
      const session = await config.manifestStore.getMultipartUpload(uploadId);
      if (!session || session.bucket !== bucket || session.key !== key) {
        return errorResponse(404, "NoSuchUpload", "The specified multipart upload does not exist", url.pathname);
      }

      let requestedParts: Array<{ partNumber: number; etag: string }>;
      try {
        requestedParts = parseCompleteMultipartParts(new TextDecoder().decode(requestBody));
      } catch (err) {
        return errorResponse(400, "MalformedXML", (err as Error).message, url.pathname);
      }
      if (requestedParts.length === 0) {
        return errorResponse(400, "MalformedXML", "CompleteMultipartUpload requires at least one part", url.pathname);
      }

      const uploadedParts = await config.manifestStore.listMultipartParts(uploadId);
      const partMap = new Map(uploadedParts.map((p) => [p.partNumber, p]));

      let prevPartNum = 0;
      let totalBytes = 0;
      const orderedData: Uint8Array[] = [];
      const md5Concat = new Uint8Array(requestedParts.length * 16);

      for (let i = 0; i < requestedParts.length; i++) {
        const reqPart = requestedParts[i];
        if (reqPart.partNumber <= prevPartNum) {
          return errorResponse(400, "InvalidPartOrder", "The list of parts was not in ascending order", url.pathname);
        }
        prevPartNum = reqPart.partNumber;

        const stored = partMap.get(reqPart.partNumber);
        if (!stored || normalizeEtag(stored.etag) !== normalizeEtag(reqPart.etag)) {
          return errorResponse(400, "InvalidPart", `Part ${reqPart.partNumber} missing or ETag mismatch`, url.pathname);
        }
        orderedData.push(stored.data);
        totalBytes += stored.data.byteLength;
        md5Concat.set(Buffer.from(normalizeEtag(stored.etag), "hex"), i * 16);
      }

      const combined = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of orderedData) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
      }

      const finalEtag = `"${md5Hex(md5Concat)}-${requestedParts.length}"`;
      const manifest = await sealAndAnchorObject({
        bucket,
        key,
        body: combined,
        contentType: session.contentType,
        etag: finalEtag,
      });

      await config.manifestStore.abortMultipartUpload(uploadId);

      return xmlResponse(
        200,
        completeMultipartUploadXml({
          location: `${url.origin}/${bucket}/${key}`,
          bucket,
          key,
          etag: manifest.etag,
        }),
        { etag: manifest.etag, "x-amz-version-id": manifest.versionId },
      );
    }

    // Multipart abort: DELETE /<bucket>/<key>?uploadId=ID
    if (req.method === "DELETE" && url.searchParams.has("uploadId")) {
      const uploadId = url.searchParams.get("uploadId")!;
      const session = await config.manifestStore.getMultipartUpload(uploadId);
      if (!session || session.bucket !== bucket || session.key !== key) {
        return errorResponse(404, "NoSuchUpload", "The specified multipart upload does not exist", url.pathname);
      }
      await config.manifestStore.abortMultipartUpload(uploadId);
      return new Response(null, { status: 204 });
    }

    // Standard PutObject
    if (req.method === "PUT") {
      const md5Err = verifyContentMd5(req.headers, requestBody, url.pathname);
      if (md5Err) return md5Err;
      const contentType = req.headers.get("content-type") ?? "application/octet-stream";
      const etag = `"${md5Hex(requestBody)}"`;
      const manifest = await sealAndAnchorObject({
        bucket,
        key,
        body: requestBody,
        contentType,
        etag,
      });
      return new Response(null, {
        status: 200,
        headers: {
          etag: manifest.etag,
          "x-amz-version-id": manifest.versionId,
          "x-happbucket-blake3": manifest.blake3Root,
        },
      });
    }

    // Standard HeadObject / GetObject / DeleteObject
    const manifest = await config.manifestStore.getManifest(bucket, key);

    if (req.method === "DELETE") {
      if (manifest) {
        const retired = await config.manifestStore.retireManifest(bucket, key);
        if (retired) {
          await config.blobDriver.delete(manifest.blobRef);
        }
      }
      return new Response(null, { status: 204 });
    }

    if (!manifest) {
      return errorResponse(404, "NoSuchKey", "The specified key does not exist.", url.pathname);
    }

    const commonHeaders: Record<string, string> = {
      etag: manifest.etag,
      "content-type": manifest.contentType,
      "last-modified": new Date(manifest.createdAtMs).toUTCString(),
      "accept-ranges": "bytes",
      "x-amz-version-id": manifest.versionId,
      "x-happbucket-blake3": manifest.blake3Root,
    };

    if (req.method === "HEAD") {
      return new Response(null, {
        status: 200,
        headers: {
          ...commonHeaders,
          "content-length": String(manifest.sizeBytes),
        },
      });
    }

    if (req.method === "GET") {
      const dek = unwrapDek(config.masterKey, bucket, key, manifest.wrappedDek);
      const rangeHeader = req.headers.get("range");

      if (rangeHeader) {
        const parsedRange = parseByteRange(rangeHeader, manifest.sizeBytes);
        if (!parsedRange.ok) {
          return new Response(null, {
            status: 416,
            headers: {
              "content-range": `bytes */${manifest.sizeBytes}`,
            },
          });
        }
        const slice = await openChunkedRange(
          (s, e) => config.blobDriver.getRange(manifest.blobRef, s, e),
          dek,
          parsedRange.start,
          parsedRange.end,
        );
        return new Response(new Uint8Array(slice), {
          status: 206,
          headers: {
            ...commonHeaders,
            "content-range": `bytes ${parsedRange.start}-${parsedRange.end}/${manifest.sizeBytes}`,
            "content-length": String(slice.byteLength),
          },
        });
      }

      if (manifest.sizeBytes === 0) {
        return new Response(new Uint8Array(0), {
          status: 200,
          headers: {
            ...commonHeaders,
            "content-length": "0",
          },
        });
      }

      const ciphertext = await config.blobDriver.getRange(manifest.blobRef);
      const plaintext = openChunkedObject(ciphertext, dek);
      return new Response(new Uint8Array(plaintext), {
        status: 200,
        headers: {
          ...commonHeaders,
          "content-length": String(plaintext.byteLength),
        },
      });
    }

    return errorResponse(405, "MethodNotAllowed", `Method ${req.method} not allowed`, url.pathname);
  };
}
