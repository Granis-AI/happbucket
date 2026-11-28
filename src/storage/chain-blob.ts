import { createHash } from "node:crypto";
import type { ManifestStore } from "../manifest/store";
import type { BlobDriver, BlobStats } from "./driver";

export const CHAIN_BLOB_MAX_PART_BYTES = 1024 * 1024; // 1 MiB zome PART_MAX_BYTES
export const DEFAULT_CHAIN_VAULT_MAX_BYTES = 500 * 1024 * 1024; // 500 MiB Mode A recommendation
const CHAIN_BLOB_BUCKET = "chain-blobs";

interface ChainBlobHeader {
  v: 1;
  totalBytes: number;
  partSize: number;
  partCount: number;
}

function sha256Hex(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function encodeHeaderPart(header: ChainBlobHeader): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(header));
}

function decodeHeaderPart(bytes: Uint8Array): ChainBlobHeader {
  const parsed = JSON.parse(new TextDecoder().decode(bytes)) as Partial<ChainBlobHeader>;
  if (
    parsed.v !== 1 ||
    typeof parsed.totalBytes !== "number" ||
    typeof parsed.partSize !== "number" ||
    typeof parsed.partCount !== "number"
  ) {
    throw new Error("Invalid Mode A chain blob header part");
  }
  return parsed as ChainBlobHeader;
}

export interface ChainBlobDriverOptions {
  manifestStore: ManifestStore;
  partSizeBytes?: number;
  maxVaultBytes?: number;
}

/**
 * Mode A pure-chain `BlobDriver` storing encrypted blob slices as <= 1 MiB `ObjectPart`
 * private entries on the Holochain cell (`put_part` / `get_part`) with zero external blob storage.
 */
export class ChainBlobDriver implements BlobDriver {
  private readonly manifestStore: ManifestStore;
  private readonly partSizeBytes: number;
  private readonly maxVaultBytes: number;
  private readonly knownSizes = new Map<string, number>();

  constructor(options: ChainBlobDriverOptions) {
    this.manifestStore = options.manifestStore;
    const partSize = options.partSizeBytes ?? CHAIN_BLOB_MAX_PART_BYTES;
    if (!Number.isInteger(partSize) || partSize <= 0 || partSize > CHAIN_BLOB_MAX_PART_BYTES) {
      throw new Error(`partSizeBytes must be between 1 and ${CHAIN_BLOB_MAX_PART_BYTES}, got ${partSize}`);
    }
    this.partSizeBytes = partSize;
    this.maxVaultBytes = options.maxVaultBytes ?? DEFAULT_CHAIN_VAULT_MAX_BYTES;
  }

  private partCoords(blobRef: string): { key: string; uploadId: string } {
    const digest = sha256Hex(blobRef);
    return {
      key: digest,
      uploadId: digest.slice(0, 32),
    };
  }

  private async readHeader(blobRef: string): Promise<ChainBlobHeader | null> {
    const { key, uploadId } = this.partCoords(blobRef);
    const raw = await this.manifestStore.getPart(CHAIN_BLOB_BUCKET, key, uploadId, 1);
    if (!raw) return null;
    return decodeHeaderPart(raw);
  }

  async put(blobRef: string, data: Uint8Array): Promise<{ blobRef: string; sizeBytes: number }> {
    if (data.byteLength > this.maxVaultBytes) {
      throw new Error(
        `Mode A chain blob size ${data.byteLength} exceeds maxVaultBytes (${this.maxVaultBytes})`,
      );
    }
    const { key, uploadId } = this.partCoords(blobRef);
    const partCount = data.byteLength === 0 ? 0 : Math.ceil(data.byteLength / this.partSizeBytes);
    const headerBytes = encodeHeaderPart({
      v: 1,
      totalBytes: data.byteLength,
      partSize: this.partSizeBytes,
      partCount,
    });

    await this.manifestStore.putPart({
      bucket: CHAIN_BLOB_BUCKET,
      key,
      uploadId,
      partNumber: 1,
      data: headerBytes,
      sha256: sha256Hex(headerBytes),
    });

    for (let i = 0; i < partCount; i++) {
      const start = i * this.partSizeBytes;
      const end = Math.min(data.byteLength, start + this.partSizeBytes);
      const slice = data.subarray(start, end);
      await this.manifestStore.putPart({
        bucket: CHAIN_BLOB_BUCKET,
        key,
        uploadId,
        partNumber: i + 2,
        data: slice,
        sha256: sha256Hex(slice),
      });
    }

    this.knownSizes.set(key, data.byteLength);
    return { blobRef, sizeBytes: data.byteLength };
  }

  async getRange(
    blobRef: string,
    startInclusive?: number,
    endInclusive?: number,
  ): Promise<Uint8Array> {
    const { key, uploadId } = this.partCoords(blobRef);
    const header = await this.readHeader(blobRef);
    if (!header) {
      throw new Error(`Chain blob not found: ${blobRef}`);
    }

    const totalSize = header.totalBytes;
    if (startInclusive === undefined && endInclusive === undefined) {
      if (totalSize === 0) return new Uint8Array(0);
      const out = new Uint8Array(totalSize);
      let offset = 0;
      for (let i = 0; i < header.partCount; i++) {
        const part = await this.manifestStore.getPart(CHAIN_BLOB_BUCKET, key, uploadId, i + 2);
        if (!part) {
          throw new Error(`Missing Mode A chain part ${i + 2} for ${blobRef}`);
        }
        out.set(part, offset);
        offset += part.byteLength;
      }
      if (offset !== totalSize) {
        throw new Error(`Short Mode A chain read for ${blobRef}: ${offset} != ${totalSize}`);
      }
      return out;
    }

    const start = startInclusive ?? 0;
    const end = endInclusive ?? totalSize - 1;
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end < start || end >= totalSize) {
      throw new Error(`Range [${start}, ${end}] out of bounds for chain blob size ${totalSize}`);
    }

    const firstPartIdx = Math.floor(start / header.partSize);
    const lastPartIdx = Math.floor(end / header.partSize);
    const out = new Uint8Array(end - start + 1);
    let outOffset = 0;

    for (let idx = firstPartIdx; idx <= lastPartIdx; idx++) {
      const part = await this.manifestStore.getPart(CHAIN_BLOB_BUCKET, key, uploadId, idx + 2);
      if (!part) {
        throw new Error(`Missing Mode A chain part ${idx + 2} for ${blobRef}`);
      }
      const partStart = idx * header.partSize;
      const sliceStart = Math.max(0, start - partStart);
      const sliceEnd = Math.min(part.byteLength, end - partStart + 1);
      const slice = part.subarray(sliceStart, sliceEnd);
      out.set(slice, outOffset);
      outOffset += slice.byteLength;
    }

    return out;
  }

  async head(blobRef: string): Promise<{ exists: boolean; sizeBytes: number }> {
    const header = await this.readHeader(blobRef);
    return header ? { exists: true, sizeBytes: header.totalBytes } : { exists: false, sizeBytes: 0 };
  }

  async delete(blobRef: string): Promise<boolean> {
    const { key } = this.partCoords(blobRef);
    const existed = this.knownSizes.delete(key);
    if (existed) return true;
    const header = await this.readHeader(blobRef);
    return header !== null;
  }

  async stats(): Promise<BlobStats> {
    let totalBytes = 0;
    for (const size of this.knownSizes.values()) {
      totalBytes += size;
    }
    return {
      blobCount: this.knownSizes.size,
      totalBytes,
    };
  }
}
