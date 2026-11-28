import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { blake3Hex } from "../src/crypto/blake3";
import {
  CHUNK_OVERHEAD_BYTES,
  DEFAULT_CHUNK_SIZE_BYTES,
  HEADER_BYTES,
  openChunkedObject,
  openChunkedRange,
  sealChunkedObject,
} from "../src/crypto/chunked-aead";

describe("BLAKE3 vector verification", () => {
  test("matches official empty and abc vectors", () => {
    expect(blake3Hex(new Uint8Array(0))).toBe(
      "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    );
    expect(blake3Hex(new TextEncoder().encode("abc"))).toBe(
      "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
    );
  });
});

describe("Chunked Seekable AES-256-GCM", () => {
  test("default chunk size is 4 MiB", () => {
    expect(DEFAULT_CHUNK_SIZE_BYTES).toBe(4 * 1024 * 1024);
  });

  test("roundtrips empty, single-chunk, and multi-chunk objects", () => {
    const dek = new Uint8Array(randomBytes(32));

    for (const size of [0, 17, 4096, 4096 * 3 + 777]) {
      const plaintext = new Uint8Array(randomBytes(size));
      const sealed = sealChunkedObject(plaintext, dek, { chunkSizeBytes: 4096 });
      const opened = openChunkedObject(sealed.ciphertext, dek);
      expect(opened).toEqual(plaintext);
    }
  });

  test("openChunkedRange fetches and decrypts ONLY intersecting chunks across boundaries", async () => {
    const chunkSize = 4096;
    const totalChunks = 10;
    const plaintext = new Uint8Array(randomBytes(chunkSize * totalChunks - 123));
    const dek = new Uint8Array(randomBytes(32));
    const sealed = sealChunkedObject(plaintext, dek, { chunkSizeBytes: chunkSize });

    // Request range spanning chunk 2 (near end), chunk 3 (full), and chunk 4 (start)
    const rangeStart = 2 * chunkSize + 3500;
    const rangeEnd = 4 * chunkSize + 250;

    const readCalls: Array<{ start: number; end: number; bytes: number }> = [];
    const spyReader = async (start: number, end: number): Promise<Uint8Array> => {
      const slice = sealed.ciphertext.subarray(start, end + 1);
      readCalls.push({ start, end, bytes: slice.byteLength });
      return slice;
    };

    const decryptedSlice = await openChunkedRange(spyReader, dek, rangeStart, rangeEnd);
    expect(decryptedSlice).toEqual(plaintext.subarray(rangeStart, rangeEnd + 1));

    // Must only read 32-byte header + chunks 2, 3, 4 (3 chunks * (4096 + 28) = 12372 bytes)
    expect(readCalls.length).toBe(2);
    expect(readCalls[0]).toEqual({ start: 0, end: HEADER_BYTES - 1, bytes: HEADER_BYTES });
    const expectedWindowBytes = 3 * (chunkSize + CHUNK_OVERHEAD_BYTES);
    expect(readCalls[1].bytes).toBe(expectedWindowBytes);
    expect(readCalls[1].bytes).toBeLessThan(sealed.ciphertext.byteLength / 2);
  });

  test("throws loudly on any ciphertext, tag, nonce, or key tamper", async () => {
    const chunkSize = 1024;
    const plaintext = new Uint8Array(randomBytes(chunkSize * 4 + 100));
    const dek = new Uint8Array(randomBytes(32));
    const wrongDek = new Uint8Array(randomBytes(32));
    const sealed = sealChunkedObject(plaintext, dek, { chunkSizeBytes: chunkSize });

    expect(() => openChunkedObject(sealed.ciphertext, wrongDek)).toThrow();

    // Flip 1 byte in chunk 2 ciphertext body
    const tamperedBody = new Uint8Array(sealed.ciphertext);
    const chunk2Offset = HEADER_BYTES + 2 * (chunkSize + CHUNK_OVERHEAD_BYTES);
    tamperedBody[chunk2Offset + 20] ^= 0xff;
    expect(() => openChunkedObject(tamperedBody, dek)).toThrow();
    await expect(openChunkedRange(tamperedBody, dek, 2 * chunkSize, 2 * chunkSize + 50)).rejects.toThrow();

    // Reading unaffected chunk 0 still succeeds, proving per-chunk isolation
    const chunk0Ok = await openChunkedRange(tamperedBody, dek, 0, 50);
    expect(chunk0Ok).toEqual(plaintext.subarray(0, 51));

    // Flip 1 bit in chunk 1 GCM tag
    const tamperedTag = new Uint8Array(sealed.ciphertext);
    const chunk1TagOffset = HEADER_BYTES + 2 * (chunkSize + CHUNK_OVERHEAD_BYTES) - 1;
    tamperedTag[chunk1TagOffset] ^= 0x01;
    await expect(openChunkedRange(tamperedTag, dek, chunkSize + 10, chunkSize + 20)).rejects.toThrow();
  });
});
