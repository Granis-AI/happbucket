/**
 * Pure TypeScript 256-bit BLAKE3 hash (RFC / official BLAKE3 specification).
 * Used for `ObjectManifest.blake3_root` verification and content integrity.
 */

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START = 1 << 0;
const CHUNK_END = 1 << 1;
const PARENT = 1 << 2;
const ROOT = 1 << 3;
const CHUNK_LEN = 1024;
const BLOCK_LEN = 64;

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(
  state: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  mx: number,
  my: number,
): void {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 7);
}

function round(state: Uint32Array, m: Uint32Array): void {
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
}

function permute(m: Uint32Array): void {
  const copy = new Uint32Array(m);
  for (let i = 0; i < 16; i++) {
    m[i] = copy[MSG_PERMUTATION[i]];
  }
}

function compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: bigint,
  blockLen: number,
  flags: number,
): Uint32Array {
  const state = new Uint32Array(16);
  state.set(cv.subarray(0, 8), 0);
  state.set(IV.subarray(0, 4), 8);
  state[12] = Number(counter & 0xffffffffn);
  state[13] = Number((counter >> 32n) & 0xffffffffn);
  state[14] = blockLen >>> 0;
  state[15] = flags >>> 0;

  const m = new Uint32Array(blockWords);
  for (let r = 0; r < 7; r++) {
    round(state, m);
    if (r < 6) permute(m);
  }

  for (let i = 0; i < 8; i++) {
    state[i] ^= state[i + 8];
    state[i + 8] ^= cv[i];
  }
  return state;
}

function wordsFromBytes(bytes: Uint8Array): Uint32Array {
  const words = new Uint32Array(16);
  const padded = new Uint8Array(64);
  padded.set(bytes.subarray(0, Math.min(64, bytes.byteLength)));
  const view = new DataView(padded.buffer);
  for (let i = 0; i < 16; i++) {
    words[i] = view.getUint32(i * 4, true);
  }
  return words;
}

function chainingValueOf(outputState: Uint32Array): Uint32Array {
  return new Uint32Array(outputState.subarray(0, 8));
}

interface OutputNode {
  inputCv: Uint32Array;
  blockWords: Uint32Array;
  counter: bigint;
  blockLen: number;
  flags: number;
}

function rootBytes(node: OutputNode): Uint8Array {
  const state = compress(
    node.inputCv,
    node.blockWords,
    node.counter,
    node.blockLen,
    node.flags | ROOT,
  );
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    view.setUint32(i * 4, state[i], true);
  }
  return out;
}

function parentNode(leftCv: Uint32Array, rightCv: Uint32Array): OutputNode {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftCv, 0);
  blockWords.set(rightCv, 8);
  return {
    inputCv: IV,
    blockWords,
    counter: 0n,
    blockLen: BLOCK_LEN,
    flags: PARENT,
  };
}

function chunkOutput(chunk: Uint8Array, chunkCounter: bigint): OutputNode {
  let cv: Uint32Array = new Uint32Array(IV);
  const totalBlocks = Math.max(1, Math.ceil(chunk.byteLength / BLOCK_LEN));
  for (let i = 0; i < totalBlocks; i++) {
    const start = i * BLOCK_LEN;
    const end = Math.min(chunk.byteLength, start + BLOCK_LEN);
    const slice = chunk.subarray(start, end);
    let flags = 0;
    if (i === 0) flags |= CHUNK_START;
    if (i === totalBlocks - 1) flags |= CHUNK_END;
    const blockWords = wordsFromBytes(slice);
    if (i === totalBlocks - 1) {
      return {
        inputCv: cv,
        blockWords,
        counter: chunkCounter,
        blockLen: slice.byteLength,
        flags,
      };
    }
    cv = chainingValueOf(compress(cv, blockWords, chunkCounter, BLOCK_LEN, flags));
  }
  throw new Error("unreachable");
}

export function blake3(input: Uint8Array): Uint8Array {
  const cvStack: Uint32Array[] = [];
  const totalChunks = Math.max(1, Math.ceil(input.byteLength / CHUNK_LEN));

  for (let chunkIdx = 0; chunkIdx < totalChunks - 1; chunkIdx++) {
    const start = chunkIdx * CHUNK_LEN;
    const chunk = input.subarray(start, start + CHUNK_LEN);
    const out = chunkOutput(chunk, BigInt(chunkIdx));
    let newCv = chainingValueOf(
      compress(out.inputCv, out.blockWords, out.counter, out.blockLen, out.flags),
    );
    let total = chunkIdx + 1;
    while ((total & 1) === 0) {
      const left = cvStack.pop()!;
      const p = parentNode(left, newCv);
      newCv = chainingValueOf(compress(p.inputCv, p.blockWords, p.counter, p.blockLen, p.flags));
      total >>>= 1;
    }
    cvStack.push(newCv);
  }

  const lastIdx = totalChunks - 1;
  const lastChunk = input.subarray(lastIdx * CHUNK_LEN);
  let node = chunkOutput(lastChunk, BigInt(lastIdx));

  while (cvStack.length > 0) {
    const left = cvStack.pop()!;
    const right = chainingValueOf(
      compress(node.inputCv, node.blockWords, node.counter, node.blockLen, node.flags),
    );
    node = parentNode(left, right);
  }

  return rootBytes(node);
}

export function blake3Hex(input: Uint8Array): string {
  const bytes = blake3(input);
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  return hex;
}
