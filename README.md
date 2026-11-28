# hAppBucket

**An S3 endpoint you run beside your own Holochain node.** Built by [Granis AI](https://granis.ai/holochain?utm_source=happbucket&pathway=holochain).

Website: [happbucket.com](https://happbucket.com)

hAppBucket is a service in 2 parts:

- **A Holochain app** (`happbucket.happ`), keeping the file index, wrapped encryption keys, access grants, and grant revocations in your own cell.
- **A gateway** (the `happbucket` command) that speaks the S3 protocol, encrypts each file in 4 MiB chunks, and writes the chunks to storage you own (local disk, Cloudflare R2, or Mode A pure-chain entries).

Your app needs no new library. Keep the S3 SDK or tool you already use and change 2 settings: the endpoint URL and the access key (and path-style addressing, where the SDK asks for it). TypeScript and Bun apps can also import the zero-dependency `HappBucketObjectStore` client adapter from `src/index.ts`.

## Status

**Released: `v0.1.0`** (`MIT OR Apache-2.0`).

| Milestone | What | State |
|---|---|---|
| M0 | Holochain app: integrity and coordinator zomes, pinned `.happ` | Achieved |
| M1 | Gateway core: SigV4 auth, chunked encryption, S3 routes, local-disk storage, live `holochain 0.7.1` cell wiring | Achieved |
| M2 | Live Cloudflare `Worker + HolochainNodeDO + R2` package (`cloudflare/`) | Achieved (`131–187 ms` edge Range, `18.0 s` wake, `0`-blob DELETE reclaim) |
| M3 | Unmodified `rclone v1.76.0` and `restic 0.20.0` conformance (`19.3 s`) & Mode A pure-chain vault (`8.47 s` across restart) | Achieved |
| M4 | `HappBucketObjectStore` zero-dependency S3 SigV4 client adapter (`src/client/s3-object-store.ts`) | Adapter built |
| M5 | `v0.1.0` open-source release under `MIT OR Apache-2.0` | Released |

For instant evaluation with no Holochain conductor, run `happbucket dev` (in-memory index and fresh ephemeral key per run). For persistent storage backed by a live Holochain `0.7.1` conductor, run `happbucket serve --blob-driver fs|chain|r2` or deploy [`cloudflare/`](./cloudflare/README.md).

## Try it

Requires [Bun](https://bun.sh) 1.2 or newer, `openssl`, and any S3 client. The examples use the AWS CLI, version 2.13 or newer. The 2 `export` lines below replace any real AWS keys in that terminal until you close it.

```bash
git clone https://github.com/Granis-AI/happbucket && cd happbucket
bun install

# a throwaway access key; the gateway reads these 2 variables and never prints the secret
export AWS_ACCESS_KEY_ID="dev-$(openssl rand -hex 4)"
export AWS_SECRET_ACCESS_KEY="$(openssl rand -hex 20)"

# start the gateway in the background of this terminal
bun run happbucket dev &
```

It prints `hAppBucket 0.1.0 is serving S3 at http://127.0.0.1:9000`. Now use it:

```bash
export AWS_ENDPOINT_URL=http://127.0.0.1:9000 AWS_DEFAULT_REGION=us-east-1
aws s3 mb s3://demo
aws s3 cp ./photo.jpg s3://demo/photo.jpg
aws s3 ls s3://demo
```

From code, with Bun's built-in S3 client:

```ts
import { S3Client } from "bun";

const s3 = new S3Client({
  endpoint: "http://127.0.0.1:9000",
  bucket: "demo",
  region: "us-east-1",
  accessKeyId: process.env.AWS_ACCESS_KEY_ID,
  secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
});

await s3.write("notes/hello.txt", "hello");
console.log(await s3.file("notes/hello.txt").text()); // hello
```

Stop the gateway with `kill %1`. Listing all buckets (`aws s3 ls` with no bucket) is not implemented yet. Options: `bun run happbucket dev --port 9000 --host 127.0.0.1 --data ./happbucket-data`.

`bun run check:quickstart` runs this whole path against the real AWS CLI: create a bucket, upload (including a multipart upload), list, download byte-for-byte, read a range across a chunk boundary, read through a presigned URL, run the Bun sample, delete and confirm the disk space is freed, confirm a wrong secret is refused and the secret never reaches disk, and confirm a restart is a clean slate.

## How it works

```text
        S3 clients (AWS CLI, Bun.s3, your SDK)
                       │  signed S3 requests
                       ▼
              hAppBucket gateway
        checks each signature, encrypts in 4 MiB chunks
              │                         │
   index, keys, grants          encrypted chunks
              ▼                         ▼
      your Holochain cell      your disk, or your R2 bucket (M2)
```

- **Rules stay with your key.** Each write is designed to pass through a capability grant in your Holochain cell, signed by your own agent key. Revoking the grant closes the S3 key that depends on it.
- **Files are sealed before they are stored.** Every 4 MiB chunk is encrypted with AES-256-GCM under its own subkey and carries its own tamper check, so a range read fetches and verifies only the chunks it crosses.
- **Deletes free space.** Removing an object retires its entry in the index and removes its chunks from storage.

Two storage modes are planned behind the same S3 endpoint: Mode B (the primary mode) keeps a compact index in the cell and the encrypted chunks in external storage, for buckets of any size; Mode A keeps small vaults (under 500 MiB) entirely on the chain.

More detail: [how it works](https://happbucket.com/how-it-works).

## Development

```bash
bun install
bun test                # gateway, SigV4, encryption, Mode A, R2, and HappBucketObjectStore suites
bun run typecheck
bun run check:quickstart
bun run check:holochain # live holochain 0.7.1 Mode A & Mode B conformance (Docker)
bun run check:tools     # live rclone v1.76.0 & restic 0.20.0 conformance (Docker)
bun run build:zomes     # builds the zomes and packs happbucket.happ (needs Rust and the Holochain `hc` CLI)
bun run build:site      # renders happbucket.com into site/dist
```

Pinned versions: `holochain 0.7.1`, `hdk 0.7.1`, `hdi 0.8.1`, `@holochain/client 0.21.1` (see [`node-versions.json`](./node-versions.json)).

## Why Granis built this

[Granis](https://granis.ai/holochain/start) is central intelligence for your life and business. Granis Personal keeps a person's working record in storage that person controls, and since 1 Nov 2026 it also runs on Holochain. Database work reached parity there; files were the gap: a 17 MiB ceiling per object, range reads that fetched whole files, no signed links, and deletes that freed 0 bytes. hAppBucket closes that gap as a general-purpose open-source component with Holochain-native names and schemas and no Granis logic inside, so any hApp can use it.

Start with [Granis Personal on Holochain](https://granis.ai/holochain/start), or explore related projects from Granis AI: [hAppRadar](https://happradar.com), the independent record of Holochain projects, and [hAppAuth](https://happauth.com), sign-in across Holochain apps.

## Licence

Licensed under either of [Apache License, Version 2.0](./LICENSE-APACHE) or [MIT licence](./LICENSE-MIT), at your option.
