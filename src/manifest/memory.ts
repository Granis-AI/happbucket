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

export function encodeContinuationToken(marker: string): string {
  return `hb1:${Buffer.from(marker, "utf8").toString("hex")}`;
}

export function decodeContinuationToken(token: string): string {
  if (!token.startsWith("hb1:")) {
    throw new Error("Invalid continuation-token");
  }
  const hex = token.slice(4);
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) {
    throw new Error("Malformed continuation-token");
  }
  return Buffer.from(hex, "hex").toString("utf8");
}

export class MemoryManifestStore implements ManifestStore {
  private buckets = new Map<string, BucketRecord>();
  private manifests = new Map<string, Map<string, ObjectManifestRecord>>();
  private retiredCount = new Map<string, number>();
  private uploads = new Map<string, MultipartUploadSession>();
  private uploadParts = new Map<string, Map<number, MultipartPartRecord>>();
  private chainParts = new Map<string, Uint8Array>();
  private revocations: GrantRevocationRecord[] = [];

  async createBucket(
    bucket: string,
    options: { versioning?: BucketRecord["versioning"]; defaultRetentionDays?: number | null } = {},
  ): Promise<BucketRecord> {
    const existing = this.buckets.get(bucket);
    if (existing) return existing;
    const rec: BucketRecord = {
      bucket,
      createdAtMs: Date.now(),
      versioning: options.versioning ?? "Disabled",
      defaultRetentionDays: options.defaultRetentionDays ?? null,
    };
    this.buckets.set(bucket, rec);
    this.manifests.set(bucket, new Map());
    return rec;
  }

  async getBucket(bucket: string): Promise<BucketRecord | null> {
    return this.buckets.get(bucket) ?? null;
  }

  async putManifest(manifest: ObjectManifestRecord): Promise<ObjectManifestRecord> {
    let bucketMap = this.manifests.get(manifest.bucket);
    if (!bucketMap) {
      await this.createBucket(manifest.bucket);
      bucketMap = this.manifests.get(manifest.bucket)!;
    }
    if (bucketMap.has(manifest.key)) {
      this.retiredCount.set(manifest.bucket, (this.retiredCount.get(manifest.bucket) ?? 0) + 1);
    }
    bucketMap.set(manifest.key, { ...manifest });
    return { ...manifest };
  }

  async getManifest(
    bucket: string,
    key: string,
    versionId?: string,
  ): Promise<ObjectManifestRecord | null> {
    const rec = this.manifests.get(bucket)?.get(key);
    if (!rec) return null;
    if (versionId && rec.versionId !== versionId) return null;
    return { ...rec };
  }

  async listManifests(query: ListManifestsQuery): Promise<ListManifestsResult> {
    const bucketMap = this.manifests.get(query.bucket);
    const prefix = query.prefix ?? "";
    const delimiter = query.delimiter;
    const maxKeys = Math.max(1, Math.min(1000, query.maxKeys ?? 1000));
    const afterMarker = query.continuationToken
      ? decodeContinuationToken(query.continuationToken)
      : null;

    if (!bucketMap) {
      return {
        bucket: query.bucket,
        prefix,
        delimiter,
        manifests: [],
        commonPrefixes: [],
        isTruncated: false,
      };
    }

    type Item =
      | { kind: "object"; sortKey: string; manifest: ObjectManifestRecord }
      | { kind: "prefix"; sortKey: string };

    const seenPrefixes = new Set<string>();
    const items: Item[] = [];

    const sortedKeys = Array.from(bucketMap.keys()).sort();
    for (const key of sortedKeys) {
      if (!key.startsWith(prefix)) continue;
      const manifest = bucketMap.get(key)!;
      if (delimiter && delimiter.length > 0) {
        const rest = key.slice(prefix.length);
        const idx = rest.indexOf(delimiter);
        if (idx !== -1) {
          const cp = `${prefix}${rest.slice(0, idx + delimiter.length)}`;
          if (!seenPrefixes.has(cp)) {
            seenPrefixes.add(cp);
            items.push({ kind: "prefix", sortKey: cp });
          }
          continue;
        }
      }
      items.push({ kind: "object", sortKey: key, manifest: { ...manifest } });
    }

    items.sort((a, b) => (a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : 0));

    const filtered =
      afterMarker !== null ? items.filter((it) => it.sortKey > afterMarker) : items;

    const isTruncated = filtered.length > maxKeys;
    const page = filtered.slice(0, maxKeys);
    const nextContinuationToken =
      isTruncated && page.length > 0
        ? encodeContinuationToken(page[page.length - 1].sortKey)
        : undefined;

    const manifests: ObjectManifestRecord[] = [];
    const commonPrefixes: string[] = [];
    for (const item of page) {
      if (item.kind === "object") manifests.push(item.manifest);
      else commonPrefixes.push(item.sortKey);
    }

    return {
      bucket: query.bucket,
      prefix,
      delimiter,
      manifests,
      commonPrefixes,
      isTruncated,
      nextContinuationToken,
    };
  }

  async retireManifest(bucket: string, key: string, versionId?: string): Promise<boolean> {
    const bucketMap = this.manifests.get(bucket);
    if (!bucketMap) return false;
    const rec = bucketMap.get(key);
    if (!rec) return false;
    if (versionId && rec.versionId !== versionId) return false;
    bucketMap.delete(key);
    this.retiredCount.set(bucket, (this.retiredCount.get(bucket) ?? 0) + 1);
    return true;
  }

  async bucketUsage(bucket: string): Promise<BucketUsageRecord> {
    const bucketMap = this.manifests.get(bucket);
    let liveObjects = 0;
    let liveBytes = 0;
    if (bucketMap) {
      for (const m of bucketMap.values()) {
        liveObjects += 1;
        liveBytes += m.sizeBytes;
      }
    }
    let partsCount = 0;
    let partBytes = 0;
    for (const [k, data] of this.chainParts.entries()) {
      if (k.startsWith(`${bucket}\0`)) {
        partsCount += 1;
        partBytes += data.byteLength;
      }
    }
    return {
      bucket,
      liveObjects,
      liveBytes,
      retiredObjects: this.retiredCount.get(bucket) ?? 0,
      partsCount,
      partBytes,
    };
  }

  async createMultipartUpload(
    bucket: string,
    key: string,
    contentType: string,
  ): Promise<MultipartUploadSession> {
    if (!this.buckets.has(bucket)) {
      await this.createBucket(bucket);
    }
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
    if (!parts) {
      throw new Error(`NoSuchUpload: ${part.uploadId}`);
    }
    const stored: MultipartPartRecord = {
      ...part,
      data: new Uint8Array(part.data),
    };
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
    const key = `${part.bucket}\0${part.key}\0${part.uploadId}\0${part.partNumber}`;
    this.chainParts.set(key, new Uint8Array(part.data));
    return { sha256: part.sha256, sizeBytes: part.data.byteLength };
  }

  async getPart(
    bucket: string,
    key: string,
    uploadId: string,
    partNumber: number,
  ): Promise<Uint8Array | null> {
    const k = `${bucket}\0${key}\0${uploadId}\0${partNumber}`;
    const found = this.chainParts.get(k);
    return found ? new Uint8Array(found) : null;
  }

  async revokeGrant(
    grantTag: string,
    keyId: string,
    reason = "",
  ): Promise<GrantRevocationRecord> {
    const rec: GrantRevocationRecord = {
      grantTag,
      keyId,
      revokedAtMs: Date.now(),
      reason,
    };
    this.revocations.push(rec);
    return rec;
  }

  async isGrantRevoked(query: { grantTag?: string; keyId?: string }): Promise<boolean> {
    if (!query.grantTag && !query.keyId) return false;
    return this.revocations.some((rev) => {
      const tagOk = query.grantTag ? rev.grantTag === query.grantTag : true;
      const keyOk = query.keyId ? rev.keyId === query.keyId : true;
      return tagOk && keyOk;
    });
  }
}
