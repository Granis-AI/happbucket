import { createS3Router, type S3GatewayConfig } from "./s3/router";

export interface StartServerOptions extends S3GatewayConfig {
  port?: number;
  hostname?: string;
}

export function startS3Server(options: StartServerOptions) {
  const router = createS3Router(options);
  return Bun.serve({
    port: options.port ?? 0,
    hostname: options.hostname ?? "127.0.0.1",
    fetch: router,
  });
}

export * from "./crypto/blake3";
export * from "./crypto/chunked-aead";
export * from "./holochain/cell-admin";
export * from "./manifest/holochain";
export * from "./manifest/memory";
export * from "./manifest/store";
export * from "./s3/router";
export * from "./s3/sigv4";
export * from "./storage/driver";
export * from "./storage/local-fs";
export * from "./storage/r2";
export * from "./storage/r2-s3";
