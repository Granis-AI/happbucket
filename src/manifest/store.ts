export interface BucketRecord {
  bucket: string;
  createdAtMs: number;
  versioning: "Disabled" | "Enabled" | "Suspended";
  defaultRetentionDays: number | null;
}

export interface ObjectManifestRecord {
  bucket: string;
  key: string;
  versionId: string;
  etag: string;
  sizeBytes: number;
  plaintextSha256: string;
  blake3Root: string;
  contentType: string;
  blobRef: string;
  chunkSizeBytes: number;
  wrappedDek: string;
  createdAtMs: number;
}

export interface ListManifestsQuery {
  bucket: string;
  prefix?: string;
  delimiter?: string;
  continuationToken?: string;
  maxKeys?: number;
}

export interface ListManifestsResult {
  bucket: string;
  prefix: string;
  delimiter?: string;
  manifests: ObjectManifestRecord[];
  commonPrefixes: string[];
  isTruncated: boolean;
  nextContinuationToken?: string;
}

export interface BucketUsageRecord {
  bucket: string;
  liveObjects: number;
  liveBytes: number;
  retiredObjects: number;
  partsCount: number;
  partBytes: number;
}

export interface MultipartPartRecord {
  uploadId: string;
  partNumber: number;
  etag: string;
  sha256: string;
  sizeBytes: number;
  data: Uint8Array;
}

export interface MultipartUploadSession {
  uploadId: string;
  bucket: string;
  key: string;
  contentType: string;
  createdAtMs: number;
}

export interface ObjectPartInput {
  bucket: string;
  key: string;
  uploadId: string;
  partNumber: number;
  data: Uint8Array;
  sha256: string;
}

export interface GrantRevocationRecord {
  grantTag: string;
  keyId: string;
  revokedAtMs: number;
  reason: string;
}

export interface ManifestStore {
  createBucket(bucket: string, options?: { versioning?: BucketRecord["versioning"]; defaultRetentionDays?: number | null }): Promise<BucketRecord>;
  getBucket(bucket: string): Promise<BucketRecord | null>;
  putManifest(manifest: ObjectManifestRecord): Promise<ObjectManifestRecord>;
  getManifest(bucket: string, key: string, versionId?: string): Promise<ObjectManifestRecord | null>;
  listManifests(query: ListManifestsQuery): Promise<ListManifestsResult>;
  retireManifest(bucket: string, key: string, versionId?: string): Promise<boolean>;
  bucketUsage(bucket: string): Promise<BucketUsageRecord>;

  // Multipart staging
  createMultipartUpload(bucket: string, key: string, contentType: string): Promise<MultipartUploadSession>;
  getMultipartUpload(uploadId: string): Promise<MultipartUploadSession | null>;
  putMultipartPart(part: MultipartPartRecord): Promise<MultipartPartRecord>;
  listMultipartParts(uploadId: string): Promise<MultipartPartRecord[]>;
  abortMultipartUpload(uploadId: string): Promise<boolean>;

  // Mode A pure-chain part support
  putPart(part: ObjectPartInput): Promise<{ sha256: string; sizeBytes: number }>;
  getPart(bucket: string, key: string, uploadId: string, partNumber: number): Promise<Uint8Array | null>;

  // Capability / key revocation
  revokeGrant(grantTag: string, keyId: string, reason?: string): Promise<GrantRevocationRecord>;
  isGrantRevoked(query: { grantTag?: string; keyId?: string }): Promise<boolean>;
}
