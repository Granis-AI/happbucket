export interface BlobStats {
  blobCount: number;
  totalBytes: number;
}

export interface BlobDriver {
  put(blobRef: string, data: Uint8Array): Promise<{ blobRef: string; sizeBytes: number }>;
  getRange(blobRef: string, startInclusive?: number, endInclusive?: number): Promise<Uint8Array>;
  head(blobRef: string): Promise<{ exists: boolean; sizeBytes: number }>;
  delete(blobRef: string): Promise<boolean>;
  stats(): Promise<BlobStats>;
}
