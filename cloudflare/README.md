# hAppBucket on Cloudflare Containers + R2

Deploy a single-tenant **hAppBucket** (`holochain 0.7.1` + S3 gateway) in your own Cloudflare account using **Cloudflare Workers + Durable Objects (`HolochainNodeDO`) + Cloudflare Containers + R2**.

## Architecture

- **Edge Read & Auth Plane (`cloudflare/worker/index.ts`)**:
  - Verifies AWS SigV4 (`Authorization` header and presigned URLs) at the Cloudflare edge via Web Crypto (`crypto.subtle`) — unauthenticated, malformed, expired, or revoked calls fail with `403` without waking the container.
  - Caches bucket metadata, object manifests, and grant revocations in Durable Object SQLite inside `HolochainNodeDO`.
  - Serves cached `GET`, byte-range `Range: 206`, `HEAD`, and `ListObjectsV2` directly from DO SQLite + R2 (`R2BlobDriver`, fetching only the 32-byte `HBK1` header and intersecting `4 MiB` `AES-256-GCM` chunks) with **zero container wake**.
- **Container Consensus & Write Plane (`cloudflare/container/`)**:
  - Runs pinned `holochain 0.7.1` (`MALLOC_ARENA_MAX=2`) and `happbucket serve` inside the container.
  - Mutations (`PUT`, `DELETE`, Multipart uploads, `POST ?delete`, grant revocations) wake the container, anchor manifests on the Holochain source chain, write/delete encrypted R2 chunks, and refresh the DO SQLite cache.
  - Hydrates conductor & `lair` keystore state from R2 with fail-closed `HBK2` AEAD verification (`get-and-open ... - | zstd -d -c | tar -xf -`) and checkpoints atomically on `SIGTERM` using lossless byte-exact SQLCipher copies (`ZSTD_LEVEL=1`).

## Quickstart

1. Build the deterministic `.happ` bundle from the repo root:

   ```bash
   bun run build:zomes
   ```

2. Copy `cloudflare/wrangler.toml.example` to `cloudflare/wrangler.toml` and fill in your R2 bucket names and prefix.

3. Provision secrets in your Cloudflare Worker (never commit secret values):

   ```bash
   wrangler secret put AWS_ACCESS_KEY_ID
   wrangler secret put AWS_SECRET_ACCESS_KEY
   wrangler secret put HAPPBUCKET_MASTER_KEY     # 64-char hex (32 bytes)
   wrangler secret put LAIR_PASSPHRASE
   wrangler secret put R2_ENVELOPE_KEY           # 64-char hex (32 bytes)
   wrangler secret put R2_S3_ENDPOINT
   wrangler secret put R2_ACCESS_KEY_ID
   wrangler secret put R2_SECRET_ACCESS_KEY
   ```

4. Deploy:

   ```bash
   cd cloudflare && wrangler deploy
   ```
