import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
} from "node:crypto";

export const DEFAULT_CHUNK_SIZE_BYTES = 4 * 1024 * 1024; // 4 MiB
export const HEADER_MAGIC = new Uint8Array([0x48, 0x42, 0x4b, 0x31]); // "HBK1"
export const HEADER_BYTES = 32;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const CHUNK_OVERHEAD_BYTES = NONCE_BYTES + TAG_BYTES; // 28 bytes

export interface ChunkedHeader {
  chunkSizeBytes: number;
  plaintextSize: number;
  salt: Uint8Array;
}

export interface SealChunkedResult {
  ciphertext: Uint8Array;
  header: ChunkedHeader;
  plaintextSize: number;
  ciphertextSize: number;
  plaintextSha256: string;
  ciphertextSha256: string;
}

export type RangeReadFn = (
  startInclusive: number,
  endInclusive: number,
) => Promise<Uint8Array> | Uint8Array;

function assertKey(key: Uint8Array): void {
  if (key.byteLength !== 32) {
    throw new Error(`DEK must be 32 bytes for AES-256-GCM, got ${key.byteLength}`);
  }
}

function assertChunkSize(chunkSizeBytes: number): void {
  if (!Number.isInteger(chunkSizeBytes) || chunkSizeBytes <= 0 || chunkSizeBytes > 64 * 1024 * 1024) {
    throw new Error(`Invalid chunkSizeBytes: ${chunkSizeBytes}`);
  }
}

export function encodeHeader(header: ChunkedHeader): Uint8Array {
  assertChunkSize(header.chunkSizeBytes);
  if (header.salt.byteLength !== 16) {
    throw new Error(`Header salt must be 16 bytes, got ${header.salt.byteLength}`);
  }
  const buf = new Uint8Array(HEADER_BYTES);
  const view = new DataView(buf.buffer);
  buf.set(HEADER_MAGIC, 0);
  view.setUint32(4, header.chunkSizeBytes, false);
  view.setBigUint64(8, BigInt(header.plaintextSize), false);
  buf.set(header.salt, 16);
  return buf;
}

export function decodeHeader(bytes: Uint8Array): ChunkedHeader {
  if (bytes.byteLength < HEADER_BYTES) {
    throw new Error(`Chunked AEAD header truncated: ${bytes.byteLength} < ${HEADER_BYTES}`);
  }
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== HEADER_MAGIC[i]) {
      throw new Error("Invalid chunked AEAD magic header");
    }
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, HEADER_BYTES);
  const chunkSizeBytes = view.getUint32(4, false);
  assertChunkSize(chunkSizeBytes);
  const plaintextSizeBig = view.getBigUint64(8, false);
  if (plaintextSizeBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("Plaintext size exceeds MAX_SAFE_INTEGER");
  }
  const salt = new Uint8Array(bytes.subarray(16, 32));
  return {
    chunkSizeBytes,
    plaintextSize: Number(plaintextSizeBig),
    salt,
  };
}

function deriveChunkKey(dek: Uint8Array, salt: Uint8Array, chunkIndex: number): Uint8Array {
  const info = Buffer.from(`happbucket-chunk-v1:${chunkIndex}`, "utf8");
  const raw = hkdfSync("sha256", dek, salt, info, 32);
  return new Uint8Array(raw);
}

function buildChunkAad(salt: Uint8Array, chunkIndex: number, isFinal: boolean): Uint8Array {
  const aad = new Uint8Array(16 + 4 + 1);
  aad.set(salt, 0);
  new DataView(aad.buffer).setUint32(16, chunkIndex, false);
  aad[20] = isFinal ? 1 : 0;
  return aad;
}

export function expectedCiphertextSize(plaintextSize: number, chunkSizeBytes: number): number {
  if (plaintextSize === 0) return HEADER_BYTES;
  const numChunks = Math.ceil(plaintextSize / chunkSizeBytes);
  return HEADER_BYTES + plaintextSize + numChunks * CHUNK_OVERHEAD_BYTES;
}

/**
 * Seal plaintext into seekable chunked AES-256-GCM ciphertext with per-chunk HKDF-SHA256 subkeys.
 */
export function sealChunkedObject(
  plaintext: Uint8Array,
  dek: Uint8Array,
  options: { chunkSizeBytes?: number; salt?: Uint8Array } = {},
): SealChunkedResult {
  assertKey(dek);
  const chunkSizeBytes = options.chunkSizeBytes ?? DEFAULT_CHUNK_SIZE_BYTES;
  assertChunkSize(chunkSizeBytes);

  const salt = options.salt ? new Uint8Array(options.salt) : new Uint8Array(randomBytes(16));
  if (salt.byteLength !== 16) {
    throw new Error(`Salt must be 16 bytes, got ${salt.byteLength}`);
  }

  const plaintextSize = plaintext.byteLength;
  const plaintextSha256 = createHash("sha256").update(plaintext).digest("hex");
  const header: ChunkedHeader = { chunkSizeBytes, plaintextSize, salt };
  const headerBytes = encodeHeader(header);

  const totalOut = expectedCiphertextSize(plaintextSize, chunkSizeBytes);
  const ciphertext = new Uint8Array(totalOut);
  ciphertext.set(headerBytes, 0);

  if (plaintextSize === 0) {
    return {
      ciphertext,
      header,
      plaintextSize: 0,
      ciphertextSize: totalOut,
      plaintextSha256,
      ciphertextSha256: createHash("sha256").update(ciphertext).digest("hex"),
    };
  }

  const numChunks = Math.ceil(plaintextSize / chunkSizeBytes);
  let outOffset = HEADER_BYTES;

  for (let chunkIndex = 0; chunkIndex < numChunks; chunkIndex++) {
    const pStart = chunkIndex * chunkSizeBytes;
    const pEnd = Math.min(plaintextSize, pStart + chunkSizeBytes);
    const plainChunk = plaintext.subarray(pStart, pEnd);
    const isFinal = chunkIndex === numChunks - 1;

    const subkey = deriveChunkKey(dek, salt, chunkIndex);
    const nonce = randomBytes(NONCE_BYTES);
    const cipher = createCipheriv("aes-256-gcm", subkey, nonce);
    cipher.setAAD(buildChunkAad(salt, chunkIndex, isFinal));
    const enc = cipher.update(plainChunk);
    const fin = cipher.final();
    const tag = cipher.getAuthTag();

    ciphertext.set(nonce, outOffset);
    outOffset += NONCE_BYTES;
    ciphertext.set(enc, outOffset);
    outOffset += enc.byteLength;
    ciphertext.set(fin, outOffset);
    outOffset += fin.byteLength;
    ciphertext.set(tag, outOffset);
    outOffset += TAG_BYTES;
  }

  return {
    ciphertext,
    header,
    plaintextSize,
    ciphertextSize: outOffset,
    plaintextSha256,
    ciphertextSha256: createHash("sha256").update(ciphertext).digest("hex"),
  };
}

function decryptChunkRecord(
  record: Uint8Array,
  dek: Uint8Array,
  salt: Uint8Array,
  chunkIndex: number,
  isFinal: boolean,
  expectedPlainLen: number,
): Uint8Array {
  if (record.byteLength !== expectedPlainLen + CHUNK_OVERHEAD_BYTES) {
    throw new Error(
      `Corrupt chunk ${chunkIndex}: expected ${expectedPlainLen + CHUNK_OVERHEAD_BYTES} bytes, got ${record.byteLength}`,
    );
  }
  const nonce = record.subarray(0, NONCE_BYTES);
  const body = record.subarray(NONCE_BYTES, record.byteLength - TAG_BYTES);
  const tag = record.subarray(record.byteLength - TAG_BYTES);

  const subkey = deriveChunkKey(dek, salt, chunkIndex);
  const decipher = createDecipheriv("aes-256-gcm", subkey, nonce);
  decipher.setAAD(buildChunkAad(salt, chunkIndex, isFinal));
  decipher.setAuthTag(tag);
  const dec1 = decipher.update(body);
  const dec2 = decipher.final();
  const out = new Uint8Array(dec1.byteLength + dec2.byteLength);
  out.set(dec1, 0);
  out.set(dec2, dec1.byteLength);
  return out;
}

/**
 * Decrypt and verify an entire sealed chunked AEAD object.
 */
export function openChunkedObject(ciphertext: Uint8Array, dek: Uint8Array): Uint8Array {
  assertKey(dek);
  const header = decodeHeader(ciphertext);
  const expectedTotal = expectedCiphertextSize(header.plaintextSize, header.chunkSizeBytes);
  if (ciphertext.byteLength !== expectedTotal) {
    throw new Error(
      `Ciphertext length mismatch: expected ${expectedTotal}, got ${ciphertext.byteLength}`,
    );
  }
  if (header.plaintextSize === 0) {
    return new Uint8Array(0);
  }

  const out = new Uint8Array(header.plaintextSize);
  const numChunks = Math.ceil(header.plaintextSize / header.chunkSizeBytes);
  let ctOffset = HEADER_BYTES;
  let ptOffset = 0;

  for (let chunkIndex = 0; chunkIndex < numChunks; chunkIndex++) {
    const plainLen = Math.min(header.chunkSizeBytes, header.plaintextSize - ptOffset);
    const recordLen = plainLen + CHUNK_OVERHEAD_BYTES;
    const isFinal = chunkIndex === numChunks - 1;
    const record = ciphertext.subarray(ctOffset, ctOffset + recordLen);
    const plain = decryptChunkRecord(record, dek, header.salt, chunkIndex, isFinal, plainLen);
    out.set(plain, ptOffset);
    ctOffset += recordLen;
    ptOffset += plainLen;
  }

  return out;
}

/**
 * Seek, read, and verify ONLY the chunks intersecting inclusive plaintext byte range [start..end].
 */
export async function openChunkedRange(
  source: Uint8Array | RangeReadFn,
  dek: Uint8Array,
  start: number,
  end: number,
  knownHeader?: ChunkedHeader,
): Promise<Uint8Array> {
  assertKey(dek);
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end < start) {
    throw new Error(`Invalid byte range: [${start}, ${end}]`);
  }

  const readSlice: RangeReadFn =
    typeof source === "function"
      ? source
      : (s, e) => source.subarray(s, e + 1);

  const header = knownHeader ?? decodeHeader(await readSlice(0, HEADER_BYTES - 1));

  if (header.plaintextSize === 0) {
    throw new Error("Cannot read non-empty byte range from empty object");
  }
  if (end >= header.plaintextSize) {
    throw new Error(
      `Range end ${end} out of bounds for plaintextSize ${header.plaintextSize}`,
    );
  }

  const { chunkSizeBytes, plaintextSize, salt } = header;
  const numChunks = Math.ceil(plaintextSize / chunkSizeBytes);
  const firstChunk = Math.floor(start / chunkSizeBytes);
  const lastChunk = Math.floor(end / chunkSizeBytes);
  const stride = chunkSizeBytes + CHUNK_OVERHEAD_BYTES;

  const ctStart = HEADER_BYTES + firstChunk * stride;
  const lastChunkPlainLen =
    lastChunk === numChunks - 1
      ? plaintextSize - lastChunk * chunkSizeBytes
      : chunkSizeBytes;
  const ctEnd = HEADER_BYTES + lastChunk * stride + lastChunkPlainLen + CHUNK_OVERHEAD_BYTES - 1;

  const chunkWindow = await readSlice(ctStart, ctEnd);
  const expectedWindowLen = ctEnd - ctStart + 1;
  if (chunkWindow.byteLength !== expectedWindowLen) {
    throw new Error(
      `Short read from blob driver: expected ${expectedWindowLen} bytes, got ${chunkWindow.byteLength}`,
    );
  }

  const out = new Uint8Array(end - start + 1);
  let outPos = 0;
  let winOffset = 0;

  for (let chunkIndex = firstChunk; chunkIndex <= lastChunk; chunkIndex++) {
    const chunkPlainStart = chunkIndex * chunkSizeBytes;
    const chunkPlainLen = Math.min(chunkSizeBytes, plaintextSize - chunkPlainStart);
    const recordLen = chunkPlainLen + CHUNK_OVERHEAD_BYTES;
    const isFinal = chunkIndex === numChunks - 1;

    const record = chunkWindow.subarray(winOffset, winOffset + recordLen);
    const decrypted = decryptChunkRecord(record, dek, salt, chunkIndex, isFinal, chunkPlainLen);

    const sliceStart = Math.max(0, start - chunkPlainStart);
    const sliceEnd = Math.min(chunkPlainLen, end - chunkPlainStart + 1);
    const slice = decrypted.subarray(sliceStart, sliceEnd);
    out.set(slice, outPos);
    outPos += slice.byteLength;
    winOffset += recordLen;
  }

  return out;
}
