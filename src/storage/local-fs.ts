import { createHash } from "node:crypto";
import { mkdir, open, readdir, rename, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import type { BlobDriver, BlobStats } from "./driver";

interface RefMap {
  [key: string]: number;
}

/**
 * Content-addressed local filesystem blob driver with reference counting and
 * immediate byte reclamation when the last reference is deleted.
 */
export class LocalFsBlobDriver implements BlobDriver {
  private readonly blobsDir: string;
  private readonly refsPath: string;
  private refsCache: RefMap | null = null;
  private lock: Promise<void> = Promise.resolve();

  constructor(private readonly rootDir: string) {
    this.blobsDir = join(rootDir, "blobs");
    this.refsPath = join(rootDir, "refs.json");
  }

  private async withLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.lock;
    let release!: () => void;
    this.lock = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private blobKey(blobRef: string): string {
    return createHash("sha256").update(blobRef).digest("hex");
  }

  private blobPath(blobKey: string): string {
    return join(this.blobsDir, `${blobKey}.blob`);
  }

  private async loadRefs(): Promise<RefMap> {
    if (this.refsCache) return this.refsCache;
    await mkdir(this.blobsDir, { recursive: true });
    try {
      const text = await Bun.file(this.refsPath).text();
      this.refsCache = JSON.parse(text) as RefMap;
    } catch {
      this.refsCache = {};
    }
    return this.refsCache;
  }

  private async saveRefs(refs: RefMap): Promise<void> {
    this.refsCache = refs;
    const tmp = `${this.refsPath}.tmp`;
    await Bun.write(tmp, JSON.stringify(refs));
    await rename(tmp, this.refsPath);
  }

  async put(blobRef: string, data: Uint8Array): Promise<{ blobRef: string; sizeBytes: number }> {
    return this.withLock(async () => {
      const refs = await this.loadRefs();
      const key = this.blobKey(blobRef);
      const path = this.blobPath(key);
      const tmp = `${path}.tmp-${crypto.randomUUID()}`;

      await Bun.write(tmp, data);
      await rename(tmp, path);
      refs[key] = (refs[key] ?? 0) + 1;
      await this.saveRefs(refs);
      return { blobRef, sizeBytes: data.byteLength };
    });
  }

  async getRange(
    blobRef: string,
    startInclusive?: number,
    endInclusive?: number,
  ): Promise<Uint8Array> {
    const path = this.blobPath(this.blobKey(blobRef));
    const st = await stat(path);
    const size = st.size;

    if (startInclusive === undefined && endInclusive === undefined) {
      return new Uint8Array(await Bun.file(path).arrayBuffer());
    }

    const start = startInclusive ?? 0;
    const end = endInclusive ?? size - 1;
    if (start < 0 || end < start || end >= size) {
      throw new Error(`Range [${start}, ${end}] out of bounds for blob size ${size}`);
    }

    const length = end - start + 1;
    const buf = new Uint8Array(length);
    const fh = await open(path, "r");
    try {
      let totalRead = 0;
      while (totalRead < length) {
        const { bytesRead } = await fh.read(buf, totalRead, length - totalRead, start + totalRead);
        if (bytesRead === 0) break;
        totalRead += bytesRead;
      }
      if (totalRead !== length) {
        throw new Error(`Short read on ${path}: expected ${length}, got ${totalRead}`);
      }
      return buf;
    } finally {
      await fh.close();
    }
  }

  async head(blobRef: string): Promise<{ exists: boolean; sizeBytes: number }> {
    const path = this.blobPath(this.blobKey(blobRef));
    try {
      const st = await stat(path);
      return { exists: true, sizeBytes: st.size };
    } catch {
      return { exists: false, sizeBytes: 0 };
    }
  }

  async delete(blobRef: string): Promise<boolean> {
    return this.withLock(async () => {
      const refs = await this.loadRefs();
      const key = this.blobKey(blobRef);
      const count = refs[key] ?? 0;
      if (count <= 1) {
        delete refs[key];
        await this.saveRefs(refs);
        await rm(this.blobPath(key), { force: true });
        return count === 1;
      }
      refs[key] = count - 1;
      await this.saveRefs(refs);
      return true;
    });
  }

  async stats(): Promise<BlobStats> {
    await mkdir(this.blobsDir, { recursive: true });
    const entries = await readdir(this.blobsDir, { withFileTypes: true });
    let blobCount = 0;
    let totalBytes = 0;
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith(".blob")) continue;
      const st = await stat(join(this.blobsDir, entry.name));
      blobCount += 1;
      totalBytes += st.size;
    }
    return { blobCount, totalBytes };
  }
}
