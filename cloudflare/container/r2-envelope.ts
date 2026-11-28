#!/usr/bin/env bun
/**
 * Streaming AWS SigV4 R2 client + customer-keyed AES-256-GCM envelope (`happbucket-node-state/2`).
 *
 * - Single-pass `seal-and-put`: computes plaintext SHA-256 + AES-256-GCM encryption + ciphertext SHA-256.
 * - Zero-temp `get-and-open` when `out_plain_path == "-"`: verifies ciphertext size & SHA-256,
 *   then streams decrypted plaintext directly to stdout for `| zstd -d -c | tar -xf -`.
 */
import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import {
  closeSync,
  createReadStream,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";

const MAGIC = Buffer.from("HBK2", "ascii");
const IV_LEN = 12;
const TAG_LEN = 16;
const MULTIPART_THRESHOLD_BYTES = 16 * 1024 * 1024;
const PART_SIZE_BYTES = 8 * 1024 * 1024;
const MULTIPART_CONCURRENCY = 4;

interface S3Config {
  endpoint: string;
  bucket: string;
  prefix: string;
  accessKeyId: string;
  secretAccessKey: string;
}

function getConfig(): S3Config {
  const endpoint = (process.env.R2_S3_ENDPOINT ?? "").replace(/\/+$/u, "");
  const bucket = (process.env.R2_BUCKET ?? "").replace(/^\/+|\/+$/gu, "");
  const prefix = (process.env.R2_PREFIX ?? "").replace(/^\/+|\/+$/gu, "");
  const accessKeyId = process.env.R2_ACCESS_KEY_ID ?? "";
  const secretAccessKey = process.env.R2_SECRET_ACCESS_KEY ?? "";
  if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) {
    throw new Error("Missing required R2_S3_ENDPOINT, R2_BUCKET, R2_ACCESS_KEY_ID, or R2_SECRET_ACCESS_KEY");
  }
  return { endpoint, bucket, prefix, accessKeyId, secretAccessKey };
}

function getMasterKey(): Buffer {
  const hex = (process.env.R2_ENVELOPE_KEY ?? "").trim();
  if (!/^[a-f0-9]{64}$/iu.test(hex)) {
    throw new Error("R2_ENVELOPE_KEY must be a 64-character hex string (32 bytes)");
  }
  return Buffer.from(hex, "hex");
}

function deriveGenerationKey(masterKey: Buffer, generation: number): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      masterKey,
      Buffer.from(String(generation), "utf8"),
      Buffer.from("happbucket-node-state/2", "utf8"),
      32,
    ),
  );
}

function envelopeAad(generation: number, blobKey: string, plaintextBytes: number): Buffer {
  return Buffer.from(
    `happbucket-node-state/2|gen=${generation}|key=${blobKey}|pt_bytes=${plaintextBytes}`,
    "utf8",
  );
}

function hmacSha256(key: Buffer | string, msg: string): Buffer {
  return createHmac("sha256", key).update(msg).digest();
}

function sha256Hex(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function encodeS3UriSegment(seg: string): string {
  return encodeURIComponent(seg).replace(/[!'()*]/gu, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function fullObjectKey(cfg: S3Config, key: string): string {
  const clean = key.replace(/^\/+/u, "");
  return cfg.prefix ? `${cfg.prefix}/${clean}` : clean;
}

async function s3Request(
  cfg: S3Config,
  method: string,
  key: string,
  options: {
    query?: Array<[string, string]>;
    body?: Uint8Array | string;
    contentType?: string;
    retries?: number;
  } = {},
): Promise<Response> {
  const objKey = fullObjectKey(cfg, key);
  const encodedKey = objKey.split("/").map(encodeS3UriSegment).join("/");
  const canonicalUri = `/${cfg.bucket}/${encodedKey}`;
  const parsed = new URL(cfg.endpoint);
  const host = parsed.host;

  const queryPairs = [...(options.query ?? [])].map(([k, v]) => [encodeS3UriSegment(k), encodeS3UriSegment(v)] as const);
  queryPairs.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1));
  const canonicalQuery = queryPairs.map(([k, v]) => `${k}=${v}`).join("&");
  const url = `${parsed.protocol}//${host}${canonicalUri}${canonicalQuery ? `?${canonicalQuery}` : ""}`;

  const bodyBytes =
    options.body === undefined
      ? new Uint8Array(0)
      : typeof options.body === "string"
        ? Buffer.from(options.body, "utf8")
        : options.body;
  const payloadHash = sha256Hex(Buffer.from(bodyBytes));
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

    const sortedNames = Object.keys(signHeaders).sort();
    const canonicalHeaders = sortedNames.map((k) => `${k}:${signHeaders[k]}\n`).join("");
    const signedHeaders = sortedNames.join(";");
    const canonicalRequest = [method, canonicalUri, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join("\n");
    const region = "auto";
    const service = "s3";
    const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
    const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, sha256Hex(canonicalRequest)].join("\n");

    const kDate = hmacSha256(`AWS4${cfg.secretAccessKey}`, dateStamp);
    const kRegion = hmacSha256(kDate, region);
    const kService = hmacSha256(kRegion, service);
    const kSigning = hmacSha256(kService, "aws4_request");
    const signature = createHmac("sha256", kSigning).update(stringToSign).digest("hex");

    const headers: Record<string, string> = {
      Authorization: `AWS4-HMAC-SHA256 Credential=${cfg.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
    };
    if (options.contentType) headers["Content-Type"] = options.contentType;

    try {
      const res = await fetch(url, {
        method,
        headers,
        body: method === "PUT" || method === "POST" ? bodyBytes : undefined,
      });
      if (res.status >= 500 && attempt < maxAttempts) {
        await res.arrayBuffer().catch(() => undefined);
        await Bun.sleep(attempt * 300);
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (attempt < maxAttempts) await Bun.sleep(attempt * 300);
    }
  }
  throw lastErr ?? new Error(`R2 ${method} ${objKey} failed`);
}

async function assertOk(res: Response, context: string): Promise<void> {
  if (res.ok) return;
  const text = (await res.text().catch(() => "")).slice(0, 400);
  throw new Error(`${context}: HTTP ${res.status} ${text}`);
}

async function encryptFileSinglePass(
  plainPath: string,
  encPath: string,
  masterKey: Buffer,
  generation: number,
  blobKey: string,
  expectedPtSha?: string,
) {
  const plaintextBytes = statSync(plainPath).size;
  const subkey = deriveGenerationKey(masterKey, generation);
  const aad = envelopeAad(generation, blobKey, plaintextBytes);
  const iv = randomBytes(IV_LEN);
  const cipher = createCipheriv("aes-256-gcm", subkey, iv);
  cipher.setAAD(aad);

  const ptHasher = createHash("sha256");
  const ctHasher = createHash("sha256");
  let totalCtBytes = 0;

  mkdirSync(dirname(encPath), { recursive: true });
  const fd = openSync(encPath, "w", 0o600);
  try {
    const header = Buffer.concat([MAGIC, iv]);
    writeSync(fd, header);
    ctHasher.update(header);
    totalCtBytes += header.length;

    const rs = createReadStream(plainPath, { highWaterMark: 1024 * 1024 });
    for await (const chunk of rs) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      ptHasher.update(buf);
      const out = cipher.update(buf);
      if (out.length > 0) {
        writeSync(fd, out);
        ctHasher.update(out);
        totalCtBytes += out.length;
      }
    }
    const fin = cipher.final();
    if (fin.length > 0) {
      writeSync(fd, fin);
      ctHasher.update(fin);
      totalCtBytes += fin.length;
    }
    const tag = cipher.getAuthTag();
    writeSync(fd, tag);
    ctHasher.update(tag);
    totalCtBytes += tag.length;
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }

  const plaintextSha256 = ptHasher.digest("hex");
  if (expectedPtSha && expectedPtSha !== "auto" && plaintextSha256 !== expectedPtSha) {
    throw new Error(`Plaintext SHA-256 mismatch during seal: expected=${expectedPtSha} actual=${plaintextSha256}`);
  }

  return {
    plaintextSha256,
    plaintextBytes,
    ciphertextSha256: ctHasher.digest("hex"),
    ciphertextBytes: totalCtBytes,
  };
}

function readExactFd(fd: number, len: number, offset: number): Buffer {
  const buf = Buffer.allocUnsafe(len);
  let pos = 0;
  while (pos < len) {
    const n = readSync(fd, buf, pos, len - pos, offset + pos);
    if (n <= 0) throw new Error(`Unexpected EOF reading envelope at offset=${offset + pos}`);
    pos += n;
  }
  return buf;
}

async function writeStdoutStream(chunk: Buffer): Promise<void> {
  if (!process.stdout.write(chunk)) {
    await once(process.stdout, "drain");
  }
}

export async function decryptEnvelopeFile(
  encPath: string,
  outPlainPath: string,
  masterKey: Buffer,
  generation: number,
  blobKey: string,
  expectedPtSha256: string,
): Promise<void> {
  const totalSize = statSync(encPath).size;
  const minSize = MAGIC.length + IV_LEN + TAG_LEN;
  if (totalSize < minSize) {
    throw new Error(`Envelope file truncated: ${totalSize}B < ${minSize}B`);
  }
  const plaintextBytes = totalSize - minSize;

  let iv: Buffer;
  let tag: Buffer;
  const fd = openSync(encPath, "r");
  try {
    const magic = readExactFd(fd, MAGIC.length, 0);
    if (!magic.equals(MAGIC)) {
      throw new Error(`Invalid envelope magic header: ${magic.toString("hex")}`);
    }
    iv = readExactFd(fd, IV_LEN, MAGIC.length);
    tag = readExactFd(fd, TAG_LEN, totalSize - TAG_LEN);
  } finally {
    closeSync(fd);
  }

  const subkey = deriveGenerationKey(masterKey, generation);
  const aad = envelopeAad(generation, blobKey, plaintextBytes);
  const decipher = createDecipheriv("aes-256-gcm", subkey, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  const toStdout = outPlainPath === "-";
  const tmpOut = toStdout ? "" : `${outPlainPath}.part.${process.pid}`;
  let outFd = -1;
  if (!toStdout) {
    mkdirSync(dirname(tmpOut), { recursive: true });
    outFd = openSync(tmpOut, "w", 0o600);
  }
  const ptHasher = createHash("sha256");

  try {
    const ctStart = MAGIC.length + IV_LEN;
    const ctEnd = totalSize - TAG_LEN - 1;
    if (ctEnd >= ctStart) {
      const rs = createReadStream(encPath, { start: ctStart, end: ctEnd, highWaterMark: 1024 * 1024 });
      for await (const chunk of rs) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        const plain = decipher.update(buf);
        if (plain.length > 0) {
          ptHasher.update(plain);
          if (toStdout) await writeStdoutStream(plain);
          else writeSync(outFd, plain);
        }
      }
    }
    const fin = decipher.final();
    if (fin.length > 0) {
      ptHasher.update(fin);
      if (toStdout) await writeStdoutStream(fin);
      else writeSync(outFd, fin);
    }
    const actualPtSha = ptHasher.digest("hex");
    if (actualPtSha !== expectedPtSha256) {
      throw new Error(`Plaintext SHA-256 mismatch after AEAD open: expected=${expectedPtSha256} actual=${actualPtSha}`);
    }
    if (toStdout) {
      await new Promise<void>((resolve, reject) => {
        process.stdout.on("error", reject);
        process.stdout.end(() => resolve());
      });
    } else {
      fsyncSync(outFd);
    }
  } catch (err) {
    if (!toStdout) {
      if (outFd >= 0) closeSync(outFd);
      rmSync(tmpOut, { force: true });
    }
    throw err;
  }
  if (!toStdout) {
    closeSync(outFd);
    renameSync(tmpOut, outPlainPath);
  }
}

function escapeXml(value: string): string {
  return value.replace(/&/gu, "&amp;").replace(/</gu, "&lt;").replace(/>/gu, "&gt;");
}

async function uploadEnvelopeFile(cfg: S3Config, encPath: string, blobKey: string, totalBytes: number) {
  if (totalBytes <= MULTIPART_THRESHOLD_BYTES) {
    const data = readFileSync(encPath);
    const res = await s3Request(cfg, "PUT", blobKey, { body: data, contentType: "application/octet-stream" });
    await assertOk(res, `R2 single PUT ${blobKey}`);
    return { multipart: false, parts: 1 };
  }

  const initRes = await s3Request(cfg, "POST", blobKey, {
    query: [["uploads", ""]],
    contentType: "application/octet-stream",
  });
  await assertOk(initRes, `R2 CreateMultipartUpload ${blobKey}`);
  const initXml = await initRes.text();
  const uploadId = /<UploadId>([^<]+)<\/UploadId>/u.exec(initXml)?.[1];
  if (!uploadId) {
    throw new Error(`Missing UploadId in R2 CreateMultipartUpload response: ${initXml.slice(0, 300)}`);
  }

  const partCount = Math.ceil(totalBytes / PART_SIZE_BYTES);
  const etags = new Array<string>(partCount);
  const fd = openSync(encPath, "r");

  try {
    let nextIdx = 0;
    const worker = async () => {
      while (true) {
        const idx = nextIdx++;
        if (idx >= partCount) return;
        const partNumber = idx + 1;
        const offset = idx * PART_SIZE_BYTES;
        const len = Math.min(PART_SIZE_BYTES, totalBytes - offset);
        const buf = readExactFd(fd, len, offset);
        const partRes = await s3Request(cfg, "PUT", blobKey, {
          query: [["partNumber", String(partNumber)], ["uploadId", uploadId]],
          body: buf,
          contentType: "application/octet-stream",
        });
        await assertOk(partRes, `R2 UploadPart ${blobKey} #${partNumber}`);
        const etag = partRes.headers.get("etag") ?? "";
        if (!etag) throw new Error(`Missing ETag for part #${partNumber} of ${blobKey}`);
        etags[idx] = etag;
        await partRes.arrayBuffer().catch(() => undefined);
      }
    };

    await Promise.all(Array.from({ length: Math.min(MULTIPART_CONCURRENCY, partCount) }, () => worker()));
    const partsXml = etags
      .map((etag, idx) => `<Part><PartNumber>${idx + 1}</PartNumber><ETag>${escapeXml(etag)}</ETag></Part>`)
      .join("");
    const compRes = await s3Request(cfg, "POST", blobKey, {
      query: [["uploadId", uploadId]],
      body: `<CompleteMultipartUpload>${partsXml}</CompleteMultipartUpload>`,
      contentType: "application/xml",
    });
    await assertOk(compRes, `R2 CompleteMultipartUpload ${blobKey}`);
    const compText = await compRes.text();
    if (/<Error>/u.test(compText)) {
      throw new Error(`R2 CompleteMultipartUpload returned XML error: ${compText.slice(0, 400)}`);
    }
    return { multipart: true, parts: partCount };
  } catch (err) {
    await s3Request(cfg, "DELETE", blobKey, { query: [["uploadId", uploadId]], retries: 1 }).catch(() => undefined);
    throw err;
  } finally {
    closeSync(fd);
  }
}

async function cmdHead(cfg: S3Config, key: string): Promise<number> {
  const res = await s3Request(cfg, "HEAD", key);
  if (res.status === 404) return 1;
  await assertOk(res, `R2 HEAD ${key}`);
  return 0;
}

async function cmdGetJson(cfg: S3Config, key: string, outPath: string): Promise<number> {
  const res = await s3Request(cfg, "GET", key);
  if (res.status === 404) return 1;
  await assertOk(res, `R2 GET ${key}`);
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, await res.text(), { encoding: "utf8", mode: 0o600 });
  return 0;
}

async function cmdPutJson(cfg: S3Config, srcPath: string, key: string): Promise<number> {
  const res = await s3Request(cfg, "PUT", key, { body: readFileSync(srcPath, "utf8"), contentType: "application/json" });
  await assertOk(res, `R2 PUT JSON ${key}`);
  return 0;
}

async function cmdDelete(cfg: S3Config, key: string): Promise<number> {
  const res = await s3Request(cfg, "DELETE", key);
  if (res.status === 404 || res.status === 204 || res.status === 200) return 0;
  await assertOk(res, `R2 DELETE ${key}`);
  return 0;
}

async function cmdSealAndPut(
  cfg: S3Config,
  plainPath: string,
  blobKey: string,
  generationStr: string,
  expectedPtShaOrAuto: string,
  metaOutJson: string,
): Promise<number> {
  const generation = Number.parseInt(generationStr, 10);
  if (!Number.isInteger(generation) || generation < 0) throw new Error(`Invalid generation: ${generationStr}`);
  const masterKey = getMasterKey();
  const encTmp = `${plainPath}.enc.${process.pid}`;
  try {
    const t0 = performance.now();
    const { plaintextSha256, plaintextBytes, ciphertextSha256, ciphertextBytes } = await encryptFileSinglePass(
      plainPath,
      encTmp,
      masterKey,
      generation,
      blobKey,
      expectedPtShaOrAuto,
    );
    const tEnc = performance.now();
    const upload = await uploadEnvelopeFile(cfg, encTmp, blobKey, ciphertextBytes);
    const tPut = performance.now();
    mkdirSync(dirname(metaOutJson), { recursive: true });
    writeFileSync(
      metaOutJson,
      `${JSON.stringify(
        {
          plaintext_sha256: plaintextSha256,
          plaintext_bytes: plaintextBytes,
          ciphertext_sha256: ciphertextSha256,
          ciphertext_bytes: ciphertextBytes,
          multipart: upload.multipart,
          parts: upload.parts,
          encrypt_ms: Number((tEnc - t0).toFixed(3)),
          upload_ms: Number((tPut - tEnc).toFixed(3)),
        },
        null,
        2,
      )}\n`,
      "utf8",
    );
    return 0;
  } finally {
    rmSync(encTmp, { force: true });
  }
}

async function cmdGetAndOpen(
  cfg: S3Config,
  blobKey: string,
  generationStr: string,
  expectedCtSha: string,
  expectedCtSizeStr: string,
  expectedPtSha: string,
  outPlainPath: string,
): Promise<number> {
  const generation = Number.parseInt(generationStr, 10);
  const expectedCtSize = Number.parseInt(expectedCtSizeStr, 10);
  if (!Number.isInteger(generation) || generation < 0) throw new Error(`Invalid generation: ${generationStr}`);
  if (!Number.isInteger(expectedCtSize) || expectedCtSize <= 0) {
    throw new Error(`Invalid ciphertext size: ${expectedCtSizeStr}`);
  }
  const masterKey = getMasterKey();
  const baseTmp = outPlainPath === "-" ? `/tmp/r2-open-${process.pid}` : outPlainPath;
  const encTmp = `${baseTmp}.enc.${process.pid}`;
  mkdirSync(dirname(encTmp), { recursive: true });

  try {
    const res = await s3Request(cfg, "GET", blobKey);
    await assertOk(res, `R2 GET ${blobKey}`);
    if (!res.body) throw new Error(`Empty response body for ${blobKey}`);

    const ctHasher = createHash("sha256");
    let ctBytes = 0;
    const fd = openSync(encTmp, "w", 0o600);
    try {
      const reader = res.body.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.from(value);
        writeSync(fd, buf);
        ctHasher.update(buf);
        ctBytes += buf.length;
      }
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }

    const actualCtSha = ctHasher.digest("hex");
    if (ctBytes !== expectedCtSize) {
      throw new Error(`Ciphertext size mismatch for ${blobKey}: expected=${expectedCtSize} actual=${ctBytes}`);
    }
    if (actualCtSha !== expectedCtSha) {
      throw new Error(`Ciphertext SHA-256 mismatch for ${blobKey}: expected=${expectedCtSha} actual=${actualCtSha}`);
    }

    await decryptEnvelopeFile(encTmp, outPlainPath, masterKey, generation, blobKey, expectedPtSha);
    return 0;
  } finally {
    rmSync(encTmp, { force: true });
  }
}

async function main(): Promise<number> {
  const [cmd, ...args] = process.argv.slice(2);
  const cfg = getConfig();
  switch (cmd) {
    case "head":
      return cmdHead(cfg, args[0]!);
    case "get-json":
      return cmdGetJson(cfg, args[0]!, args[1]!);
    case "put-json":
      return cmdPutJson(cfg, args[0]!, args[1]!);
    case "delete":
      return cmdDelete(cfg, args[0]!);
    case "seal-and-put":
      return cmdSealAndPut(cfg, args[0]!, args[1]!, args[2]!, args[3]!, args[4]!);
    case "get-and-open":
      return cmdGetAndOpen(cfg, args[0]!, args[1]!, args[2]!, args[3]!, args[4]!, args[5]!);
    default:
      console.error("Usage: r2-envelope.ts <head|get-json|put-json|delete|seal-and-put|get-and-open> ...");
      return 2;
  }
}

if (import.meta.main) {
  main()
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(`[r2-envelope] FATAL: ${err instanceof Error ? err.stack ?? err.message : String(err)}`);
      process.exit(1);
    });
}
