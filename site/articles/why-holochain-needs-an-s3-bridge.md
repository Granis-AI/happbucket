---
title: Why Holochain Needs an S3 Bridge
description: The 5 storage gaps we found moving a personal workspace from Google Drive onto Holochain 0.7.1, and why the S3 protocol closes them for every Holochain app.
date: 2026-11-27
order: 1
---

Granis Personal keeps a person's working database in storage that person controls. The first version used a private folder in Google Drive. To serve people who want storage independent of Google, on 1 Nov 2026 we put the same workspace on [Holochain](https://www.holochain.org), a peer-to-peer framework where every participant runs their own node and signs their own data with their own key. Apps built on it are called hApps.

For database work the move went well. Chat, tasks, finance, documents and health records all reached full functional parity with the Drive version. A warm agent turn took about 5.6 s, and revoking an app's access took effect in under 5 s. The person's signing key stayed in their own keystore the whole time.

Files were the exception, and every remaining gap traced back to them.

## Database rows moved cleanly while files exposed 5 gaps

A Holochain node stores what its owner writes in a source chain: an append-only, signed log kept in an encrypted local database. Each hApp a person runs gets its own chain, and that unit is called a cell. Apps talk to the node through zome calls, which are function calls into the app's WebAssembly code. That design suits small signed records. Bulk bytes stress it in 5 specific places.

1. **A 17 MiB ceiling per object.** A zome call buffers its whole payload across a WebSocket and then inside WebAssembly memory. Above 17 MiB, single-shot uploads became brittle.
2. **Range reads fetched the whole object.** Asking for 1 MiB from the middle of a file pulled the entire file into memory and sliced it there.
3. **Signed read links had no equivalent.** Handing a browser a time-limited URL for 1 file, a routine S3 feature, had no direct primitive.
4. **Deleting a file freed 0 bytes.** An append-only chain records a deletion as 1 more entry, so the database grows when a file is removed.
5. **Hosting meant running a Linux server.** Self-hosting needed a Docker host and SSH. The goal for everyday users is a 1-click deploy into their own Cloudflare account.

## The chain multiplies every byte you store in it

We measured the cost on a live node. Objects kept inside the chain occupied about 2.8× their logical size on disk, and the time a sleeping node needs to wake grew in step with the size of its chain. A few GB of media inside the chain would push a cold start well past what a person will wait for. The [full measurement write-up](/articles/holochain-on-cloudflare-containers) has the method, the hardware and every number.

## The existing Holochain tools serve neighbouring jobs

Before designing anything we audited what the ecosystem already offers on Holochain 0.7 and later.

[`file-storage`](https://github.com/holochain-open-dev/file-storage) from holochain-open-dev is a community zome with web components. It slices an uploaded file into entries of roughly 256 KiB to 1 MiB and joins them with links. It fits small assets inside an app's own interface, such as avatars and attachments.

[`hc-http-gw`](https://github.com/holochain/hc-http-gw), the official Holochain HTTP Gateway, maps read-mostly HTTP `GET` paths onto zome calls under a fixed payload limit. It gives a web page a way to read public app data.

An S3 client expects a different contract: signed requests (AWS SigV4), `PUT` and `DELETE`, `ListObjectsV2` for browsing, multipart upload for large files, and `Range` reads that return only the requested bytes. As of Nov 2026 we found 0 production gateways in the ecosystem that speak it.

The ecosystem's direction points the same way. Architectures built on Holochain 0.7 and its Kitsune2 networking layer keep the chain focused on signed metadata, validation rules and capability grants, and pair bulk bytes with a dedicated blob engine.

## S3 is the protocol the tools already speak

S3 began as 1 cloud product's API and became the common language of object storage. Backup tools such as [rclone](https://rclone.org) and [restic](https://restic.net) speak it. So do `@aws-sdk/client-s3` and `Bun.s3`.

A Holochain node that answers S3 requests inherits all of that at once. A hApp developer points an existing SDK at a new endpoint and keeps their upload code. A person points rclone at their own node and backs up a laptop. 4 of the 5 gaps map onto features the protocol already defines: multipart upload lifts the 17 MiB ceiling, `Range` returns exact slices, presigned URLs give signed read links, and `DELETE` is expected to free the bytes. The 5th gap, hosting, is a packaging job the bridge takes on separately.

<figure class="diagram diagram-fluid diagram-compact">
<svg viewBox="0 0 380 240" role="img" aria-label="4 storage gaps on the chain and the S3 feature that closes each: the 17 MiB ceiling maps to multipart upload, whole-file reads to range reads, missing signed links to presigned URLs, and deletes that free 0 bytes to DELETE that frees space">
<defs><marker id="arrow-gap" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto"><path class="d-arrow" d="M0,0 L8,4 L0,8 z"/></marker></defs>
<text class="d-text-muted" x="85" y="20" text-anchor="middle">Gap on the chain</text>
<text class="d-text-muted" x="295" y="20" text-anchor="middle">S3 feature</text>
<rect class="d-box-muted" x="10" y="34" width="150" height="40" rx="6"/>
<text class="d-text" x="85" y="59" text-anchor="middle">17 MiB ceiling</text>
<path class="d-line" d="M160,54 H216" marker-end="url(#arrow-gap)"/>
<rect class="d-box-accent" x="220" y="34" width="150" height="40" rx="6"/>
<text class="d-text-on-accent" x="295" y="59" text-anchor="middle">Multipart upload</text>
<rect class="d-box-muted" x="10" y="86" width="150" height="40" rx="6"/>
<text class="d-text" x="85" y="111" text-anchor="middle">Whole-file reads</text>
<path class="d-line" d="M160,106 H216" marker-end="url(#arrow-gap)"/>
<rect class="d-box-accent" x="220" y="86" width="150" height="40" rx="6"/>
<text class="d-text-on-accent" x="295" y="111" text-anchor="middle">Range reads, 206</text>
<rect class="d-box-muted" x="10" y="138" width="150" height="40" rx="6"/>
<text class="d-text" x="85" y="163" text-anchor="middle">No signed links</text>
<path class="d-line" d="M160,158 H216" marker-end="url(#arrow-gap)"/>
<rect class="d-box-accent" x="220" y="138" width="150" height="40" rx="6"/>
<text class="d-text-on-accent" x="295" y="163" text-anchor="middle">Presigned URLs</text>
<rect class="d-box-muted" x="10" y="190" width="150" height="40" rx="6"/>
<text class="d-text" x="85" y="215" text-anchor="middle">Deletes free 0 B</text>
<path class="d-line" d="M160,210 H216" marker-end="url(#arrow-gap)"/>
<rect class="d-box-accent" x="220" y="190" width="150" height="40" rx="6"/>
<text class="d-text-on-accent" x="295" y="215" text-anchor="middle">DELETE frees space</text>
</svg>
<figcaption>4 of the 5 gaps map directly onto features the S3 protocol already defines.</figcaption>
</figure>

## Every hApp can use the same bridge

The design that follows from these measurements keeps the chain small and gives the bytes their own home. The Holochain cell holds the signed index of what exists and who may touch it. The file contents travel as encrypted chunks to storage the owner controls. [Keys in Holochain, Ciphertext Anywhere](/articles/keys-in-holochain-ciphertext-anywhere) walks through that split in detail, and the [How it works](/how-it-works) page tracks what is built today.

We hit this gap building [Granis Personal on Holochain](https://granis.ai/holochain?utm_source=happbucket&pathway=holochain), and the gap belongs to the whole ecosystem. Any hApp that handles photos, recordings, exports or backups meets the same 17 MiB ceiling and the same growing chain. hAppBucket is the bridge built as a general-purpose component, with Holochain-native names and schemas and 0 Granis product logic inside, so the next builder who needs file storage can start from an S3 endpoint.
