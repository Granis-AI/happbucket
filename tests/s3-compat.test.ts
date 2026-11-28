import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemoryManifestStore } from "../src/manifest/memory";
import {
  deriveSigningKey,
  formatAmzDate,
  type S3Credential,
  signSigV4Headers,
  verifySigV4Request,
} from "../src/s3/sigv4";
import { parseCompleteMultipartParts } from "../src/s3/xml";
import { startS3Server } from "../src/server";
import { LocalFsBlobDriver } from "../src/storage/local-fs";

function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function buildStreamingSigV4Request(input: {
  url: URL;
  chunks: Uint8Array[];
  cred: S3Credential;
  date: Date;
  region?: string;
  tamperChunkSig?: boolean;
  decodedLengthOverride?: number;
}): { headers: Headers; body: Uint8Array } {
  const region = input.region ?? "us-east-1";
  const service = "s3";
  const { amzDate, dateStamp } = formatAmzDate(input.date);
  const scope = `${dateStamp}/${region}/${service}/aws4_request`;
  const decodedLength =
    input.decodedLengthOverride ??
    input.chunks.reduce((sum, c) => sum + c.byteLength, 0);

  const canonicalHeaders =
    `content-encoding:aws-chunked\n` +
    `host:${input.url.host}\n` +
    `x-amz-content-sha256:STREAMING-AWS4-HMAC-SHA256-PAYLOAD\n` +
    `x-amz-date:${amzDate}\n` +
    `x-amz-decoded-content-length:${decodedLength}\n`;
  const signedHeaders =
    "content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length";
  const canonicalRequest = [
    "PUT",
    input.url.pathname,
    "",
    canonicalHeaders,
    signedHeaders,
    "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
  ].join("\n");
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256Hex(canonicalRequest)].join("\n");
  const signingKey = deriveSigningKey(input.cred.secretAccessKey, dateStamp, region, service);
  const seedSig = createHmac("sha256", signingKey).update(stringToSign, "utf8").digest("hex");

  const emptySha = sha256Hex(new Uint8Array(0));
  let prevSig = seedSig;
  const parts: Uint8Array[] = [];

  for (let i = 0; i <= input.chunks.length; i++) {
    const chunk = i < input.chunks.length ? input.chunks[i]! : new Uint8Array(0);
    const chunkStr = [
      "AWS4-HMAC-SHA256-PAYLOAD",
      amzDate,
      scope,
      prevSig,
      emptySha,
      sha256Hex(chunk),
    ].join("\n");
    let chunkSig = createHmac("sha256", signingKey).update(chunkStr, "utf8").digest("hex");
    if (input.tamperChunkSig && i === 0) {
      chunkSig = "f".repeat(64);
    }
    prevSig = chunkSig;

    const line = `${chunk.byteLength.toString(16)};chunk-signature=${chunkSig}\r\n`;
    parts.push(new TextEncoder().encode(line));
    if (chunk.byteLength > 0) parts.push(chunk);
    parts.push(new TextEncoder().encode("\r\n"));
  }

  const totalLen = parts.reduce((s, p) => s + p.byteLength, 0);
  const body = new Uint8Array(totalLen);
  let off = 0;
  for (const p of parts) {
    body.set(p, off);
    off += p.byteLength;
  }

  const headers = new Headers({
    host: input.url.host,
    "content-encoding": "aws-chunked",
    "x-amz-content-sha256": "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
    "x-amz-date": amzDate,
    "x-amz-decoded-content-length": String(decodedLength),
    authorization: `AWS4-HMAC-SHA256 Credential=${input.cred.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${seedSig}`,
  });

  return { headers, body };
}

describe("S3 Third-Party Tooling Compatibility", () => {
  let tmpDir: string;
  let server: ReturnType<typeof startS3Server>;
  let baseUrl: string;

  const cred: S3Credential = {
    accessKeyId: "HBKCOMPAT01",
    secretAccessKey: "compat-secret-key-0123456789abcdef",
    grantTag: "happbucket-s3",
    active: true,
  };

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
    tmpDir = mkdtempSync(join(tmpdir(), "happbucket-compat-"));
    server = startS3Server({
      manifestStore: new MemoryManifestStore(),
      blobDriver: new LocalFsBlobDriver(tmpDir),
      credentials: [cred],
      masterKey: new Uint8Array(randomBytes(32)),
      port: 0,
    });
    baseUrl = `http://127.0.0.1:${server.port}`;
  });

  afterAll(() => {
    server.stop(true);
    rmSync(tmpDir, { recursive: true, force: true });
  });

  test("parseCompleteMultipartParts decodes numeric XML entities (&#34; and &#x22;) and reversed tag order", () => {
    const xml =
      '<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' +
      "<Part><ETag>&#34;abc123&#34;</ETag><PartNumber>1</PartNumber></Part>" +
      "<Part><ETag>&#x22;def456&#x22;</ETag><PartNumber>2</PartNumber></Part>" +
      "</CompleteMultipartUpload>";
    expect(parseCompleteMultipartParts(xml)).toEqual([
      { partNumber: 1, etag: '"abc123"' },
      { partNumber: 2, etag: '"def456"' },
    ]);
  });

  test("verifies and decodes STREAMING-AWS4-HMAC-SHA256-PAYLOAD (aws-chunked) and rejects tampered chunk signatures", async () => {
    const url = new URL(`${baseUrl}/compat-bucket/streamed.bin`);
    const now = new Date();
    const c1 = new TextEncoder().encode("first-chunk-");
    const c2 = new TextEncoder().encode("second-chunk");
    const { headers, body } = buildStreamingSigV4Request({
      url,
      chunks: [c1, c2],
      cred,
      date: now,
    });

    const verified = await verifySigV4Request({
      method: "PUT",
      url,
      headers,
      body,
      nowMs: now.getTime(),
      resolveCredential: () => cred,
    });
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(new TextDecoder().decode(verified.decodedBody)).toBe("first-chunk-second-chunk");
    }

    const tampered = buildStreamingSigV4Request({
      url,
      chunks: [c1, c2],
      cred,
      date: now,
      tamperChunkSig: true,
    });
    const badChunkRes = await verifySigV4Request({
      method: "PUT",
      url,
      headers: tampered.headers,
      body: tampered.body,
      nowMs: now.getTime(),
      resolveCredential: () => cred,
    });
    expect(badChunkRes.ok).toBe(false);
    if (!badChunkRes.ok) {
      expect(badChunkRes.code).toBe("SignatureDoesNotMatch");
    }

    const badLen = buildStreamingSigV4Request({
      url,
      chunks: [c1, c2],
      cred,
      date: now,
      decodedLengthOverride: 999,
    });
    const badLenRes = await verifySigV4Request({
      method: "PUT",
      url,
      headers: badLen.headers,
      body: badLen.body,
      nowMs: now.getTime(),
      resolveCredential: () => cred,
    });
    expect(badLenRes.ok).toBe(false);
  });

  test("handles GET ?location, Content-MD5 verification, ListObjects v1, encoding-type=url, and quiet POST ?delete", async () => {
    await signedFetch("PUT", "/compat-bucket");

    const locRes = await signedFetch("GET", "/compat-bucket?location=");
    expect(locRes.status).toBe(200);
    expect(await locRes.text()).toContain("LocationConstraint");

    // Put object via aws-chunked streaming with Content-MD5 through HTTP server
    const streamPayload = new TextEncoder().encode("restic-style-streamed-object");
    const md5B64 = createHash("md5").update(streamPayload).digest("base64");
    const streamReq = buildStreamingSigV4Request({
      url: new URL(`${baseUrl}/compat-bucket/keys/k%201.bin`),
      chunks: [streamPayload.subarray(0, 10), streamPayload.subarray(10)],
      cred,
      date: new Date(),
    });
    streamReq.headers.set("content-md5", md5B64);

    // Re-sign with content-md5? No, unsigned headers aren't required to include content-md5,
    // and router validates Content-MD5 on decoded payload.
    const putStream = await fetch(`${baseUrl}/compat-bucket/keys/k%201.bin`, {
      method: "PUT",
      headers: streamReq.headers,
      body: new Uint8Array(streamReq.body),
    });
    expect(putStream.status).toBe(200);

    const gotStream = await signedFetch("GET", "/compat-bucket/keys/k%201.bin");
    expect(gotStream.status).toBe(200);
    expect(new Uint8Array(await gotStream.arrayBuffer())).toEqual(streamPayload);

    // Bad Content-MD5 returns 400 BadDigest
    const badMd5 = await signedFetch("PUT", "/compat-bucket/bad-md5.txt", {
      body: new TextEncoder().encode("abc"),
      headers: { "content-md5": "AAAAAAAAAAAAAAAAAAAAAA==" },
    });
    expect(badMd5.status).toBe(400);
    expect(await badMd5.text()).toContain("<Code>BadDigest</Code>");

    // ListObjects v2 with encoding-type=url
    const v2Url = await signedFetch("GET", "/compat-bucket?list-type=2&encoding-type=url&prefix=keys%2F");
    expect(v2Url.status).toBe(200);
    const v2Xml = await v2Url.text();
    expect(v2Xml).toContain("<EncodingType>url</EncodingType>");
    expect(v2Xml).toContain("<Key>keys/k%201.bin</Key>");

    // ListObjects v1 pagination with marker/NextMarker
    await signedFetch("PUT", "/compat-bucket/a.txt", { body: new TextEncoder().encode("a") });
    await signedFetch("PUT", "/compat-bucket/b.txt", { body: new TextEncoder().encode("b") });
    const v1p1 = await signedFetch("GET", "/compat-bucket?max-keys=1");
    expect(v1p1.status).toBe(200);
    const v1Xml1 = await v1p1.text();
    expect(v1Xml1).toContain("<IsTruncated>true</IsTruncated>");
    const nextMarker = /<NextMarker>([^<]+)<\/NextMarker>/.exec(v1Xml1)?.[1];
    expect(nextMarker).toBe("a.txt");

    const v1p2 = await signedFetch("GET", `/compat-bucket?max-keys=2&marker=${encodeURIComponent(nextMarker!)}`);
    expect(v1p2.status).toBe(200);
    const v1Xml2 = await v1p2.text();
    expect(v1Xml2).toContain("<Key>b.txt</Key>");

    // Quiet multi-delete omits <Deleted> elements
    const quietDel = await signedFetch("POST", "/compat-bucket?delete", {
      body: new TextEncoder().encode(
        "<Delete><Quiet>true</Quiet><Object><Key>a.txt</Key></Object><Object><Key>b.txt</Key></Object></Delete>",
      ),
    });
    expect(quietDel.status).toBe(200);
    expect(await quietDel.text()).not.toContain("<Deleted>");
  });
});
