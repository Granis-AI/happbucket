import { describe, expect, test } from "bun:test";
import {
  createSignedReadUrl,
  type S3Credential,
  signSigV4Headers,
  verifySigV4Request,
} from "../src/s3/sigv4";

describe("AWS SigV4 Header & Presigned Verifier", () => {
  const credV1: S3Credential = {
    accessKeyId: "HBKKEYV1",
    secretAccessKey: "super-secret-key-v1-0123456789abcdef",
    grantTag: "happbucket-s3",
    active: true,
  };
  const credV2: S3Credential = {
    accessKeyId: "HBKKEYV2",
    secretAccessKey: "super-secret-key-v2-fedcba9876543210",
    grantTag: "happbucket-s3",
    active: true,
  };

  const baseNow = Date.UTC(2026, 10, 27, 17, 0, 0);

  test("verifies valid header-signed PUT and UNSIGNED-PAYLOAD requests", async () => {
    const body = new TextEncoder().encode("hello sovereign object");
    const targetUrl = new URL("http://127.0.0.1:9000/vault/docs/readme.txt");
    const headers = signSigV4Headers({
      method: "PUT",
      url: targetUrl,
      headers: { "content-type": "text/plain" },
      body,
      accessKeyId: credV1.accessKeyId,
      secretAccessKey: credV1.secretAccessKey,
      date: new Date(baseNow),
    });

    const okRes = await verifySigV4Request({
      method: "PUT",
      url: targetUrl,
      headers,
      body,
      nowMs: baseNow + 10_000,
      resolveCredential: (id) => (id === credV1.accessKeyId ? credV1 : null),
    });
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.mode).toBe("header");
      expect(okRes.accessKeyId).toBe(credV1.accessKeyId);
    }

    // UNSIGNED-PAYLOAD mode
    const unsignedHeaders = signSigV4Headers({
      method: "PUT",
      url: targetUrl,
      body,
      accessKeyId: credV1.accessKeyId,
      secretAccessKey: credV1.secretAccessKey,
      date: new Date(baseNow),
      unsignedPayload: true,
    });
    const unsignedRes = await verifySigV4Request({
      method: "PUT",
      url: targetUrl,
      headers: unsignedHeaders,
      body,
      nowMs: baseNow,
      resolveCredential: (id) => (id === credV1.accessKeyId ? credV1 : null),
    });
    expect(unsignedRes.ok).toBe(true);
  });

  test("rejects tampered signature, tampered body, and clock skew > 15m", async () => {
    const body = new TextEncoder().encode("immutable-bytes");
    const targetUrl = new URL("http://127.0.0.1:9000/vault/item.bin");
    const headers = signSigV4Headers({
      method: "PUT",
      url: targetUrl,
      body,
      accessKeyId: credV1.accessKeyId,
      secretAccessKey: credV1.secretAccessKey,
      date: new Date(baseNow),
    });

    // Tampered signature
    const badSigHeaders = new Headers(headers);
    badSigHeaders.set(
      "authorization",
      headers.get("authorization")!.replace(/Signature=[0-9a-f]{64}/, `Signature=${"0".repeat(64)}`),
    );
    const resTamper = await verifySigV4Request({
      method: "PUT",
      url: targetUrl,
      headers: badSigHeaders,
      body,
      nowMs: baseNow,
      resolveCredential: () => credV1,
    });
    expect(resTamper.ok).toBe(false);
    if (!resTamper.ok) expect(resTamper.code).toBe("SignatureDoesNotMatch");

    // Tampered body with signed x-amz-content-sha256
    const resBodyTamper = await verifySigV4Request({
      method: "PUT",
      url: targetUrl,
      headers,
      body: new TextEncoder().encode("tampered-bytes"),
      nowMs: baseNow,
      resolveCredential: () => credV1,
    });
    expect(resBodyTamper.ok).toBe(false);
    if (!resBodyTamper.ok) expect(resBodyTamper.code).toBe("SignatureDoesNotMatch");

    // Clock skew > 15 minutes
    const resSkew = await verifySigV4Request({
      method: "PUT",
      url: targetUrl,
      headers,
      body,
      nowMs: baseNow + 16 * 60 * 1000,
      resolveCredential: () => credV1,
    });
    expect(resSkew.ok).toBe(false);
    if (!resSkew.ok) expect(resSkew.code).toBe("RequestTimeTooSkewed");
  });

  test("verifies presigned URL, enforces expiration, key rotation, and instant revocation", async () => {
    const signedUrl = new URL(
      createSignedReadUrl({
        baseUrl: "http://127.0.0.1:9000",
        bucket: "vault",
        key: "folder/secret.pdf",
        accessKeyId: credV2.accessKeyId,
        secretAccessKey: credV2.secretAccessKey,
        expiresInSeconds: 120,
        date: new Date(baseNow),
      }),
    );

    const resolve = (id: string) =>
      [credV1, credV2].find((c) => c.accessKeyId === id) ?? null;

    // Valid within window
    const valid = await verifySigV4Request({
      method: "GET",
      url: signedUrl,
      headers: new Headers({ host: signedUrl.host }),
      body: new Uint8Array(0),
      nowMs: baseNow + 60_000,
      resolveCredential: resolve,
    });
    expect(valid.ok).toBe(true);

    // Expired after 120s
    const expired = await verifySigV4Request({
      method: "GET",
      url: signedUrl,
      headers: new Headers({ host: signedUrl.host }),
      body: new Uint8Array(0),
      nowMs: baseNow + 121_000,
      resolveCredential: resolve,
    });
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.code).toBe("ExpiredToken");

    // Instant revocation cuts active presigned URL immediately
    const revoked = await verifySigV4Request({
      method: "GET",
      url: signedUrl,
      headers: new Headers({ host: signedUrl.host }),
      body: new Uint8Array(0),
      nowMs: baseNow + 30_000,
      resolveCredential: resolve,
      isRevoked: (keyId) => keyId === credV2.accessKeyId,
    });
    expect(revoked.ok).toBe(false);
    if (!revoked.ok) expect(revoked.code).toBe("AccessDenied");

    // Key rotation: deactivate V1 while keeping V2 active
    const rotatedOff = await verifySigV4Request({
      method: "GET",
      url: new URL(
        createSignedReadUrl({
          baseUrl: "http://127.0.0.1:9000",
          bucket: "vault",
          key: "a.txt",
          accessKeyId: credV1.accessKeyId,
          secretAccessKey: credV1.secretAccessKey,
          date: new Date(baseNow),
        }),
      ),
      headers: new Headers({ host: "127.0.0.1:9000" }),
      body: new Uint8Array(0),
      nowMs: baseNow,
      resolveCredential: (id) =>
        id === credV1.accessKeyId ? { ...credV1, active: false } : credV2,
    });
    expect(rotatedOff.ok).toBe(false);
    if (!rotatedOff.ok) expect(rotatedOff.code).toBe("InvalidAccessKeyId");
  });

  test("honors x-happbucket-forwarded-host only when trustForwardedHost is enabled", async () => {
    const publicUrl = new URL("https://edge.example.workers.dev/vault/obj.bin");
    const headers = signSigV4Headers({
      method: "PUT",
      url: publicUrl,
      body: new Uint8Array(0),
      accessKeyId: credV1.accessKeyId,
      secretAccessKey: credV1.secretAccessKey,
      date: new Date(baseNow),
    });

    // Proxied internally to 127.0.0.1:8787
    const proxiedHeaders = new Headers(headers);
    proxiedHeaders.set("host", "127.0.0.1:8787");
    proxiedHeaders.set("x-happbucket-forwarded-host", "edge.example.workers.dev");
    const internalUrl = new URL("http://127.0.0.1:8787/vault/obj.bin");

    const untrusted = await verifySigV4Request({
      method: "PUT",
      url: internalUrl,
      headers: proxiedHeaders,
      body: new Uint8Array(0),
      nowMs: baseNow,
      resolveCredential: (id) => (id === credV1.accessKeyId ? credV1 : null),
    });
    expect(untrusted.ok).toBe(false);

    const trusted = await verifySigV4Request({
      method: "PUT",
      url: internalUrl,
      headers: proxiedHeaders,
      body: new Uint8Array(0),
      nowMs: baseNow,
      trustForwardedHost: true,
      resolveCredential: (id) => (id === credV1.accessKeyId ? credV1 : null),
    });
    expect(trusted.ok).toBe(true);
  });
});
