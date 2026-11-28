import type { AppWebsocket, CellId } from "@holochain/client";
import type {
  BucketRecord,
  BucketUsageRecord,
  GrantRevocationRecord,
  ListManifestsQuery,
  ListManifestsResult,
  ManifestStore,
  MultipartPartRecord,
  MultipartUploadSession,
  ObjectManifestRecord,
  ObjectPartInput,
} from "./store";

export interface HolochainManifestStoreOptions {
  appUrl: string;
  token: number[] | Uint8Array;
  cellId: CellId;
  zomeName?: string;
  origin?: string;
}

interface ZomeBucketView {
  bucket: string;
  created_at_ms: number;
  versioning: BucketRecord["versioning"];
  default_retention_days: number | null;
}

interface ZomeManifestView {
  bucket: string;
  key: string;
  version_id: string;
  etag: string;
  size_bytes: number;
  plaintext_sha256: string;
  blake3_root: string;
  content_type: string;
  blob_ref: string;
  chunk_size_bytes: number;
  wrapped_dek: string;
  created_at_ms: number;
}

interface ZomeListManifestsOutput {
  bucket: string;
  prefix: string;
  delimiter?: string | null;
  manifests: ZomeManifestView[];
  common_prefixes: string[];
  is_truncated: boolean;
  next_cursor?: string | null;
}

interface ZomeBucketUsage {
  bucket: string;
  live_objects: number;
  live_bytes: number;
  retired_objects: number;
  parts_count: number;
  part_bytes: number;
}

export interface ZomeCaller {
  callZome<T>(fnName: string, payload: unknown): Promise<T>;
  close(): Promise<void>;
}

function toManifestRecord(v: ZomeManifestView): ObjectManifestRecord {
  return {
    bucket: v.bucket,
    key: v.key,
    versionId: v.version_id,
    etag: v.etag,
    sizeBytes: v.size_bytes,
    plaintextSha256: v.plaintext_sha256,
    blake3Root: v.blake3_root,
    contentType: v.content_type,
    blobRef: v.blob_ref,
    chunkSizeBytes: v.chunk_size_bytes,
    wrappedDek: v.wrapped_dek,
    createdAtMs: v.created_at_ms,
  };
}

/**
 * Holochain 0.7.1 ManifestStore backed by the `happbucket` coordinator zome over `@holochain/client` (`0.21.1`).
 */
export class HolochainManifestStore implements ManifestStore {
  private readonly uploads = new Map<string, MultipartUploadSession>();
  private readonly uploadParts = new Map<string, Map<number, MultipartPartRecord>>();
  private readonly revokedKeyCache = new Set<string>();
  private writeChain: Promise<void> = Promise.resolve();

  constructor(private readonly caller: ZomeCaller) {}

  private async withWriteLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.writeChain;
    let release!: () => void;
    this.writeChain = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  static async connect(options: HolochainManifestStoreOptions): Promise<HolochainManifestStore> {
    const { AppWebsocket } = await import("@holochain/client");
    const origin = options.origin ?? "happbucket-gateway";
    const token = Array.isArray(options.token) ? options.token : Array.from(options.token);
    const app: AppWebsocket = await AppWebsocket.connect({
      url: new URL(options.appUrl),
      token,
      wsClientOptions: { origin, headers: { Origin: origin } } as never,
    });
    const zomeName = options.zomeName ?? "happbucket";
    const caller: ZomeCaller = {
      callZome<T>(fnName: string, payload: unknown): Promise<T> {
        return app.callZome({
          cell_id: options.cellId,
          zome_name: zomeName,
          fn_name: fnName,
          payload,
        }) as Promise<T>;
      },
      async close(): Promise<void> {
        const transport = app.client as { close?: () => Promise<void> };
        if (typeof transport.close === "function") {
          await transport.close();
        }
      },
    };
    return new HolochainManifestStore(caller);
  }

  async close(): Promise<void> {
    await this.caller.close();
  }

  async createBucket(
    bucket: string,
    options: { versioning?: BucketRecord["versioning"]; defaultRetentionDays?: number | null } = {},
  ): Promise<BucketRecord> {
    const view = await this.withWriteLock(() =>
      this.caller.callZome<ZomeBucketView>("create_bucket", {
        bucket,
        created_at_ms: Date.now(),
        versioning: options.versioning ?? "Disabled",
        default_retention_days: options.defaultRetentionDays ?? null,
      }),
    );
    return {
      bucket: view.bucket,
      createdAtMs: view.created_at_ms,
      versioning: view.versioning,
      defaultRetentionDays: view.default_retention_days,
    };
  }

  async getBucket(bucket: string): Promise<BucketRecord | null> {
    const view = await this.caller.callZome<ZomeBucketView | null>("get_bucket", bucket);
    if (!view) return null;
    return {
      bucket: view.bucket,
      createdAtMs: view.created_at_ms,
      versioning: view.versioning,
      defaultRetentionDays: view.default_retention_days,
    };
  }

  async putManifest(manifest: ObjectManifestRecord): Promise<ObjectManifestRecord> {
    const view = await this.withWriteLock(() =>
      this.caller.callZome<ZomeManifestView>("put_manifest", {
        bucket: manifest.bucket,
        key: manifest.key,
        version_id: manifest.versionId,
        etag: manifest.etag,
        size_bytes: manifest.sizeBytes,
        plaintext_sha256: manifest.plaintextSha256,
        blake3_root: manifest.blake3Root,
        content_type: manifest.contentType,
        blob_ref: manifest.blobRef,
        chunk_size_bytes: manifest.chunkSizeBytes,
        wrapped_dek: manifest.wrappedDek,
        created_at_ms: manifest.createdAtMs,
        replace_existing: true,
      }),
    );
    return toManifestRecord(view);
  }

  async getManifest(
    bucket: string,
    key: string,
    versionId?: string,
  ): Promise<ObjectManifestRecord | null> {
    const view = await this.caller.callZome<ZomeManifestView | null>("get_manifest", {
      bucket,
      key,
      version_id: versionId ?? null,
    });
    return view ? toManifestRecord(view) : null;
  }

  async listManifests(query: ListManifestsQuery): Promise<ListManifestsResult> {
    const res = await this.caller.callZome<ZomeListManifestsOutput>("list_manifests", {
      bucket: query.bucket,
      prefix: query.prefix ?? null,
      delimiter: query.delimiter ?? null,
      cursor: query.continuationToken ?? null,
      limit: query.maxKeys ?? null,
    });
    return {
      bucket: res.bucket,
      prefix: res.prefix,
      delimiter: res.delimiter ?? undefined,
      manifests: res.manifests.map(toManifestRecord),
      commonPrefixes: res.common_prefixes,
      isTruncated: res.is_truncated,
      nextContinuationToken: res.next_cursor ?? undefined,
    };
  }

  async retireManifest(bucket: string, key: string, versionId?: string): Promise<boolean> {
    return this.withWriteLock(() =>
      this.caller.callZome<boolean>("retire_manifest", {
        bucket,
        key,
        version_id: versionId ?? null,
      }),
    );
  }

  async bucketUsage(bucket: string): Promise<BucketUsageRecord> {
    const u = await this.caller.callZome<ZomeBucketUsage>("bucket_usage", bucket);
    return {
      bucket: u.bucket,
      liveObjects: u.live_objects,
      liveBytes: u.live_bytes,
      retiredObjects: u.retired_objects,
      partsCount: u.parts_count,
      partBytes: u.part_bytes,
    };
  }

  async createMultipartUpload(
    bucket: string,
    key: string,
    contentType: string,
  ): Promise<MultipartUploadSession> {
    const uploadId = crypto.randomUUID().replace(/-/g, "");
    const session: MultipartUploadSession = {
      uploadId,
      bucket,
      key,
      contentType,
      createdAtMs: Date.now(),
    };
    this.uploads.set(uploadId, session);
    this.uploadParts.set(uploadId, new Map());
    return session;
  }

  async getMultipartUpload(uploadId: string): Promise<MultipartUploadSession | null> {
    return this.uploads.get(uploadId) ?? null;
  }

  async putMultipartPart(part: MultipartPartRecord): Promise<MultipartPartRecord> {
    const parts = this.uploadParts.get(part.uploadId);
    if (!parts) throw new Error(`NoSuchUpload: ${part.uploadId}`);
    const stored: MultipartPartRecord = { ...part, data: new Uint8Array(part.data) };
    parts.set(part.partNumber, stored);
    return stored;
  }

  async listMultipartParts(uploadId: string): Promise<MultipartPartRecord[]> {
    const parts = this.uploadParts.get(uploadId);
    if (!parts) return [];
    return Array.from(parts.values()).sort((a, b) => a.partNumber - b.partNumber);
  }

  async abortMultipartUpload(uploadId: string): Promise<boolean> {
    const existed = this.uploads.delete(uploadId);
    this.uploadParts.delete(uploadId);
    return existed;
  }

  async putPart(part: ObjectPartInput): Promise<{ sha256: string; sizeBytes: number }> {
    const view = await this.withWriteLock(() =>
      this.caller.callZome<{ sha256: string; size_bytes: number }>("put_part", {
        bucket: part.bucket,
        key: part.key,
        upload_id: part.uploadId,
        part_number: part.partNumber,
        data: part.data,
        sha256: part.sha256,
      }),
    );
    return { sha256: view.sha256, sizeBytes: view.size_bytes };
  }

  async getPart(
    bucket: string,
    key: string,
    uploadId: string,
    partNumber: number,
  ): Promise<Uint8Array | null> {
    const res = await this.caller.callZome<{ data: Uint8Array } | null>("get_part", {
      bucket,
      key,
      upload_id: uploadId,
      part_number: partNumber,
      entry_hash: null,
    });
    return res ? new Uint8Array(res.data) : null;
  }

  async revokeGrant(
    grantTag: string,
    keyId: string,
    reason = "",
  ): Promise<GrantRevocationRecord> {
    const revokedAtMs = Date.now();
    this.revokedKeyCache.add(`${grantTag}\0${keyId}`);
    this.revokedKeyCache.add(`*\0${keyId}`);
    const view = await this.withWriteLock(() =>
      this.caller.callZome<{
        grant_tag: string;
        key_id: string;
        revoked_at_ms: number;
        reason: string;
      }>("revoke_grant", {
        grant_tag: grantTag,
        key_id: keyId,
        revoked_at_ms: revokedAtMs,
        reason,
      }),
    );
    return {
      grantTag: view.grant_tag,
      keyId: view.key_id,
      revokedAtMs: view.revoked_at_ms,
      reason: view.reason,
    };
  }

  async isGrantRevoked(query: { grantTag?: string; keyId?: string }): Promise<boolean> {
    if (query.keyId && this.revokedKeyCache.has(`*\0${query.keyId}`)) {
      return true;
    }
    if (query.grantTag && query.keyId && this.revokedKeyCache.has(`${query.grantTag}\0${query.keyId}`)) {
      return true;
    }
    const revoked = await this.caller.callZome<boolean>("is_grant_revoked", {
      grant_tag: query.grantTag ?? null,
      key_id: query.keyId ?? null,
    });
    if (revoked && query.keyId) {
      this.revokedKeyCache.add(`*\0${query.keyId}`);
    }
    return revoked;
  }

  async attest(challenge: string): Promise<Uint8Array> {
    return this.caller.callZome<Uint8Array>("attest", { challenge });
  }
}
