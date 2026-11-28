#!/usr/bin/env bun
/**
 * Deterministic WASM + optional DNA/hApp builder for hAppBucket (`node-versions.json`).
 *
 * Uses `--remap-path-prefix` for rustc sysroot, Cargo home, and repository root so
 * `happbucket_integrity.wasm` and `happbucket.wasm` remain byte-reproducible across hosts.
 */
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const REPO_ROOT = resolve(import.meta.dir, "..");
const PINS = JSON.parse(readFileSync(join(REPO_ROOT, "node-versions.json"), "utf8")) as {
  holochain: string;
  hdk: string;
  hdi: string;
  holochain_client: string;
  holochain_cli?: string;
  rustToolchain?: string;
};

const OUT_DIR = join(REPO_ROOT, "dist", "happbucket");
const WASM_OUT_DIR = join(OUT_DIR, "wasm");
const TARGET_DIR = join(REPO_ROOT, "target");

function run(cmd: string[], cwd: string, env: Record<string, string> = {}): string {
  const res = Bun.spawnSync(cmd, {
    cwd,
    env: { ...process.env, ...env },
    stdout: "pipe",
    stderr: "inherit",
  });
  if (res.exitCode !== 0) {
    throw new Error(`${cmd.join(" ")} exited with code ${res.exitCode}`);
  }
  return res.stdout.toString().trim();
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function findHcBinary(): string | null {
  const candidates = [
    process.env.HC_BIN,
    Bun.which("hc"),
  ].filter((x): x is string => Boolean(x));
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

const toolchain = PINS.rustToolchain;
const rustcPrefix = toolchain ? [`+${toolchain}`] : [];
const sysroot = run(["rustc", ...rustcPrefix, "--print", "sysroot"], REPO_ROOT);
const cargoHome = process.env.CARGO_HOME ?? join(process.env.HOME ?? "", ".cargo");
const remapTag = toolchain ?? "stable";

const rustflags = [
  "-C",
  "link-arg=--import-undefined",
  "--cfg",
  'getrandom_backend="custom"',
  `--remap-path-prefix=${sysroot}=/rustc/${remapTag}`,
  `--remap-path-prefix=${cargoHome}=/cargo`,
  `--remap-path-prefix=${REPO_ROOT}=/src`,
];

const cargoArgs = [
  "cargo",
  ...rustcPrefix,
  "build",
  "--release",
  "--target",
  "wasm32-unknown-unknown",
];

run(cargoArgs, REPO_ROOT, {
  CARGO_TARGET_DIR: TARGET_DIR,
  CARGO_ENCODED_RUSTFLAGS: rustflags.join("\x1f"),
});

mkdirSync(WASM_OUT_DIR, { recursive: true });
const wasmFiles = ["happbucket_integrity.wasm", "happbucket.wasm"];
const artifacts: Array<{ name: string; path: string; bytes: number; sha256: string }> = [];

for (const file of wasmFiles) {
  const src = join(TARGET_DIR, "wasm32-unknown-unknown", "release", file);
  const dest = join(WASM_OUT_DIR, file);
  copyFileSync(src, dest);
  artifacts.push({
    name: file,
    path: dest,
    bytes: statSync(dest).size,
    sha256: sha256File(dest),
  });
}

copyFileSync(join(REPO_ROOT, "dnas", "happbucket", "dna.yaml"), join(OUT_DIR, "dna.yaml"));
copyFileSync(join(REPO_ROOT, "dnas", "happbucket", "happ.yaml"), join(OUT_DIR, "happ.yaml"));

let dnaHash: string | null = null;
let dnaPath: string | null = null;
let happPath: string | null = null;

const hcBin = findHcBinary();
if (hcBin) {
  dnaPath = join(OUT_DIR, "happbucket.dna");
  happPath = join(OUT_DIR, "happbucket.happ");
  run([hcBin, "dna", "pack", OUT_DIR, "-o", dnaPath], REPO_ROOT);
  dnaHash = run([hcBin, "dna", "hash", dnaPath], REPO_ROOT).split("\n").pop()?.trim() ?? null;
  run([hcBin, "app", "pack", OUT_DIR, "-o", happPath], REPO_ROOT);
}

console.log(
  JSON.stringify(
    {
      event: "happbucket_zomes_built",
      pins: PINS,
      artifacts,
      dnaHash,
      dnaPath,
      happPath,
    },
    null,
    2,
  ),
);
