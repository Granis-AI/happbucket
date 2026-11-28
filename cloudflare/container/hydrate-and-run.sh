#!/usr/bin/env bash
# Crash-safe state hydration & atomic generation checkpointing for Holochain 0.7.1
#
# Invariants:
#   1. FAIL-CLOSED HYDRATION: verifies pointer + SHA-256 (and AEAD tag + AAD in s3-aead) BEFORE extraction.
#   2. SQLCIPHER-SAFE SNAPSHOT: copies SQLCipher DBs (reserved_bytes > 0) byte-for-byte after clean SIGTERM;
#      never runs `sqlite3 .backup` on SQLCipher DBs.
#   3. BLOB-FIRST, ATOMIC POINTER SWAP: writes `state-gen-<n+1>...` first; swaps `current.json` ONLY after upload.

set -euo pipefail

DATA_DIR="${HOLOCHAIN_DATA_DIR:-/var/lib/happbucket/data}"
R2_BACKEND="${R2_BACKEND:-s3-aead}"          # "local" or "s3-aead"
R2_LOCAL_DIR="${R2_LOCAL_DIR:-/tmp/happbucket-r2-local}"
ZSTD_LEVEL="${ZSTD_LEVEL:-1}"
ALLOW_FRESH_INIT="${ALLOW_FRESH_INIT:-0}"
VERIFY_SQLITE_ON_BOOT="${VERIFY_SQLITE_ON_BOOT:-1}"
KEEP_GENERATIONS="${KEEP_GENERATIONS:-3}"
STAGE_ROOT="${STAGE_ROOT:-/tmp/happbucket-stage}"
TIMING_OUT="${TIMING_OUT:-}"

now_ns() {
  python3 -c 'import time; print(time.monotonic_ns())'
}

record_timing() {
  local key="$1" start_ns="$2" end_ns="$3"
  if [[ -n "$TIMING_OUT" ]]; then
    local ms
    ms="$(python3 -c "print(round(($end_ns - $start_ns) / 1e6, 3))")"
    printf '%s=%s\n' "$key" "$ms" >> "$TIMING_OUT"
  fi
}

log() {
  printf '[hydrate-and-run %s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

fsync_path() {
  python3 - "$1" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PY
}

atomic_write_local_file() {
  local src="$1" dst="$2" dst_dir part
  dst_dir="$(dirname "$dst")"
  mkdir -p "$dst_dir"
  part="${dst}.part.$$"
  cp -f "$src" "$part"
  fsync_path "$part"
  mv -f "$part" "$dst"
  fsync_path "$dst_dir"
}

store_object_exists() {
  local key="$1"
  if [[ "$R2_BACKEND" == "local" ]]; then
    [[ -f "${R2_LOCAL_DIR}/${key}" ]]
  else
    bun /opt/happbucket/r2-envelope.ts head "$key" >/dev/null 2>&1
  fi
}

store_get_object() {
  local key="$1" out_path="$2"
  mkdir -p "$(dirname "$out_path")"
  if [[ "$R2_BACKEND" == "local" ]]; then
    local src="${R2_LOCAL_DIR}/${key}"
    if [[ ! -f "$src" ]]; then
      log "FATAL: object missing in local store: ${src}"
      return 1
    fi
    cp -f "$src" "$out_path"
  else
    bun /opt/happbucket/r2-envelope.ts get-json "$key" "$out_path"
  fi
}

store_put_pointer_atomic() {
  local ptr_file="$1"
  if [[ "$R2_BACKEND" == "local" ]]; then
    atomic_write_local_file "$ptr_file" "${R2_LOCAL_DIR}/current.json"
  else
    bun /opt/happbucket/r2-envelope.ts put-json "$ptr_file" "current.json"
  fi
}

is_sqlcipher_db() {
  python3 - "$1" <<'PY'
import sys
try:
    with open(sys.argv[1], "rb") as f:
        hdr = f.read(32)
except OSError:
    sys.exit(1)
if len(hdr) < 32 or hdr[:16] != b"SQLite format 3\x00":
    sys.exit(1)
sys.exit(0 if hdr[20] > 0 else 1)
PY
}

verify_all_sqlite_dbs() {
  local root_dir="$1" report
  report="$(python3 - "$root_dir" <<'PY'
import os, sqlite3, sys

root = sys.argv[1]
plaintext_ok = 0
sqlcipher_ok = 0
verified_files = []

for dirpath, _, filenames in os.walk(root):
    for fn in sorted(filenames):
        fp = os.path.join(dirpath, fn)
        if not os.path.isfile(fp) or os.path.islink(fp):
            continue
        if fn.endswith(("-wal", "-shm", "-journal")):
            continue
        try:
            with open(fp, "rb") as f:
                hdr = f.read(32)
        except OSError:
            continue
        if len(hdr) < 32 or hdr[:16] != b"SQLite format 3\x00":
            continue

        page_size = int.from_bytes(hdr[16:18], "big")
        if page_size == 1:
            page_size = 65536
        reserved = hdr[20]
        file_size = os.path.getsize(fp)

        if page_size < 512 or (page_size & (page_size - 1)) != 0:
            raise SystemExit(f"FATAL: invalid SQLite page_size={page_size} in {fp}")

        rel = os.path.relpath(fp, root)
        if reserved > 0:
            if file_size < page_size or (file_size % page_size) != 0:
                raise SystemExit(
                    f"FATAL: SQLCipher DB truncated/misaligned ({file_size}B vs page_size={page_size}) in {fp}"
                )
            sqlcipher_ok += 1
            verified_files.append(f"{rel}:sqlcipher(reserved={reserved},size={file_size})")
        else:
            conn = sqlite3.connect(f"file:{fp}?mode=ro", uri=True)
            try:
                res = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            finally:
                conn.close()
            if res != "ok":
                raise SystemExit(f"FATAL: SQLite integrity_check failed on {fp}: {res}")
            plaintext_ok += 1
            verified_files.append(f"{rel}:sqlite_pragma_ok(size={file_size})")

print(f"total={plaintext_ok + sqlcipher_ok} plaintext_pragma_ok={plaintext_ok} sqlcipher_header_aligned_ok={sqlcipher_ok} files={','.join(verified_files)}")
PY
)" || {
    log "FATAL: SQLite database verification failed"
    return 1
  }
  log "Verified SQLite databases: ${report}"
}

cmd_hydrate() {
  local t_total_start t_fetch_start t_fetch_end t_sqlite_start t_sqlite_end
  t_total_start="$(now_ns)"
  mkdir -p "$STAGE_ROOT"
  local ptr_tmp="${STAGE_ROOT}/current.json"
  local extract_stage="${STAGE_ROOT}/extract"

  rm -rf "$ptr_tmp" "$extract_stage"

  if ! store_object_exists "current.json"; then
    if [[ "$ALLOW_FRESH_INIT" == "1" ]]; then
      log "No current.json found and ALLOW_FRESH_INIT=1; initializing fresh ${DATA_DIR}"
      mkdir -p "${DATA_DIR}/conductor/lair-keystore" "${DATA_DIR}/conductor/databases"
      return 0
    fi
    log "FATAL (fail-closed): current.json missing and ALLOW_FRESH_INIT!=1; refusing to boot"
    return 1
  fi

  t_fetch_start="$(now_ns)"
  store_get_object "current.json" "$ptr_tmp"

  if [[ "$R2_BACKEND" == "s3-aead" ]]; then
    local meta_aead
    meta_aead="$(python3 - "$ptr_tmp" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    d = json.load(f)
for k in ("generation", "blob_key", "ciphertext_sha256", "ciphertext_bytes", "plaintext_sha256", "cipher"):
    if k not in d:
        raise SystemExit(f"missing field in s3-aead pointer: {k}")
if d["cipher"] != "aes-256-gcm":
    raise SystemExit(f"unexpected cipher: {d['cipher']}")
print(f"{int(d['generation'])}\t{d['blob_key']}\t{d['ciphertext_sha256']}\t{int(d['ciphertext_bytes'])}\t{d['plaintext_sha256']}")
PY
)" || {
      log "FATAL (fail-closed): invalid s3-aead current.json pointer"
      return 1
    }
    local gen blob_key ct_sha ct_size pt_sha
    IFS=$'\t' read -r gen blob_key ct_sha ct_size pt_sha <<< "$meta_aead"
    log "Hydrating AEAD stream generation=${gen} blob=${blob_key} ct_sha=${ct_sha:0:16}..."
    mkdir -p "$extract_stage"
    if ! bun /opt/happbucket/r2-envelope.ts get-and-open "$blob_key" "$gen" "$ct_sha" "$ct_size" "$pt_sha" - \
         | zstd -d -c \
         | tar -xf - -C "$extract_stage"; then
      rm -rf "$extract_stage"
      log "FATAL (fail-closed): streaming AEAD hydrate/extract pipeline failed"
      return 1
    fi
    t_fetch_end="$(now_ns)"
    record_timing "hydrate_stream_decrypt_extract_ms" "$t_fetch_start" "$t_fetch_end"
  else
    local meta gen blob_key expected_sha expected_size
    meta="$(python3 - "$ptr_tmp" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    d = json.load(f)
for k in ("generation", "blob_key", "sha256", "size_bytes"):
    if k not in d:
        raise SystemExit(f"missing field: {k}")
print(f"{int(d['generation'])}\t{d['blob_key']}\t{d['sha256']}\t{int(d['size_bytes'])}")
PY
)"
    IFS=$'\t' read -r gen blob_key expected_sha expected_size <<< "$meta"
    local local_blob="${R2_LOCAL_DIR}/${blob_key}"
    local actual_size actual_sha
    actual_size="$(stat -c '%s' "$local_blob")"
    actual_sha="$(sha256sum "$local_blob" | awk '{print $1}')"
    if [[ "$actual_size" -ne "$expected_size" || "$actual_sha" != "$expected_sha" ]]; then
      log "FATAL (fail-closed): local blob verification failed"
      return 1
    fi
    mkdir -p "$extract_stage"
    zstd -d -c "$local_blob" | tar -xf - -C "$extract_stage"
    t_fetch_end="$(now_ns)"
    record_timing "hydrate_local_extract_ms" "$t_fetch_start" "$t_fetch_end"
  fi

  t_sqlite_start="$(now_ns)"
  if [[ "$VERIFY_SQLITE_ON_BOOT" == "1" ]]; then
    verify_all_sqlite_dbs "$extract_stage"
  fi
  t_sqlite_end="$(now_ns)"
  record_timing "hydrate_sqlite_integrity_ms" "$t_sqlite_start" "$t_sqlite_end"

  local parent_dir old_dir
  parent_dir="$(dirname "$DATA_DIR")"
  mkdir -p "$parent_dir"
  old_dir="${DATA_DIR}.old.$$"
  if [[ -d "$DATA_DIR" ]]; then
    mv "$DATA_DIR" "$old_dir"
  fi
  mv "$extract_stage" "$DATA_DIR"
  rm -rf "$old_dir" "$ptr_tmp"

  local t_total_end
  t_total_end="$(now_ns)"
  record_timing "hydrate_total_ms" "$t_total_start" "$t_total_end"
  log "Hydration complete: generation=${gen} active at ${DATA_DIR}"
}

cmd_checkpoint() {
  if [[ ! -d "$DATA_DIR" ]]; then
    log "FATAL: DATA_DIR does not exist: ${DATA_DIR}"
    return 1
  fi

  local t_total_start t_backup_start t_backup_end t_comp_start t_comp_end t_put_start t_put_end
  t_total_start="$(now_ns)"

  mkdir -p "$STAGE_ROOT"
  local current_gen=-1
  local ptr_tmp="${STAGE_ROOT}/current.prev.json"
  if store_object_exists "current.json"; then
    store_get_object "current.json" "$ptr_tmp"
    current_gen="$(python3 -c "import json,sys; print(int(json.load(open(sys.argv[1]))['generation']))" "$ptr_tmp")"
    rm -f "$ptr_tmp"
  fi

  local next_gen=$((current_gen + 1))
  local blob_key
  if [[ "$R2_BACKEND" == "s3-aead" ]]; then
    blob_key="state-gen-${next_gen}.tar.zst.enc"
  else
    blob_key="state-gen-${next_gen}.tar.zst"
  fi

  local snap_stage="${STAGE_ROOT}/snap-gen-${next_gen}.$$"
  local archive_tmp="${STAGE_ROOT}/state-gen-${next_gen}.tar.zst.$$"
  local meta_tmp="${STAGE_ROOT}/seal-meta-${next_gen}.json.$$"
  local ptr_new="${STAGE_ROOT}/current.next.json.$$"

  rm -rf "$snap_stage" "$archive_tmp" "$meta_tmp" "$ptr_new"
  mkdir -p "$snap_stage"

  # Lossless byte-exact copy for SQLCipher DBs (reserved_bytes > 0; never sqlite3 .backup);
  # online sqlite3 .backup only for unencrypted SQLite DBs.
  t_backup_start="$(now_ns)"
  (
    cd "$DATA_DIR"
    while IFS= read -r -d '' rel_path; do
      rel_path="${rel_path#./}"
      local src="${DATA_DIR}/${rel_path}"
      local dst="${snap_stage}/${rel_path}"
      mkdir -p "$(dirname "$dst")"
      case "$rel_path" in
        pid_file|*/pid_file|conductor.log|*/conductor.log|*.part.*)
          continue
          ;;
        *.sqlite-wal|*.sqlite-shm|*.sqlite3-wal|*.sqlite3-shm|*.db-wal|*.db-shm)
          local base_db="${src%-wal}"
          base_db="${base_db%-shm}"
          if [[ -f "$base_db" ]] && is_sqlcipher_db "$base_db"; then
            cp -a "$src" "$dst"
          fi
          continue
          ;;
        *.sqlite|*.sqlite3|*.db)
          if is_sqlcipher_db "$src"; then
            cp -a "$src" "$dst"
          else
            sqlite3 "$src" ".timeout 5000" ".backup '${dst}'"
          fi
          ;;
        *)
          cp -a "$src" "$dst"
          ;;
      esac
    done < <(find . -mindepth 1 \( -type f -o -type l \) -print0)
  )
  t_backup_end="$(now_ns)"
  record_timing "checkpoint_sqlite_backup_ms" "$t_backup_start" "$t_backup_end"

  t_comp_start="$(now_ns)"
  tar --sort=name -cf - -C "$snap_stage" . | zstd -T0 -"${ZSTD_LEVEL}" -q -o "$archive_tmp"
  rm -rf "$snap_stage"
  t_comp_end="$(now_ns)"
  record_timing "checkpoint_compress_ms" "$t_comp_start" "$t_comp_end"

  local blob_size
  if [[ "$R2_BACKEND" == "s3-aead" ]]; then
    t_put_start="$(now_ns)"
    bun /opt/happbucket/r2-envelope.ts seal-and-put "$archive_tmp" "$blob_key" "$next_gen" auto "$meta_tmp"
    rm -f "$archive_tmp"
    blob_size="$(python3 -c "import json,sys; print(int(json.load(open(sys.argv[1]))['plaintext_bytes']))" "$meta_tmp")"

    python3 - "$ptr_new" "$next_gen" "$blob_key" "$meta_tmp" <<'PY'
import json, os, sys
from datetime import datetime, timezone

out_path, gen, blob_key, meta_path = sys.argv[1:5]
with open(meta_path, "r", encoding="utf-8") as mf:
    meta = json.load(mf)
payload = {
    "schema": "happbucket-node-state/2",
    "cipher": "aes-256-gcm",
    "generation": int(gen),
    "blob_key": blob_key,
    "ciphertext_sha256": meta["ciphertext_sha256"],
    "ciphertext_bytes": int(meta["ciphertext_bytes"]),
    "plaintext_sha256": meta["plaintext_sha256"],
    "plaintext_bytes": int(meta["plaintext_bytes"]),
    "multipart": bool(meta["multipart"]),
    "parts": int(meta["parts"]),
    "created_at_utc": datetime.now(timezone.utc).isoformat(),
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")
    f.flush()
    os.fsync(f.fileno())
PY
    rm -f "$meta_tmp"
    store_put_pointer_atomic "$ptr_new"
    rm -f "$ptr_new"
    t_put_end="$(now_ns)"
    record_timing "checkpoint_seal_and_put_ms" "$t_put_start" "$t_put_end"

    if [[ "$KEEP_GENERATIONS" -gt 0 ]]; then
      local prune_before=$((next_gen - KEEP_GENERATIONS))
      if [[ "$prune_before" -ge 0 ]]; then
        local g
        for ((g = 0; g <= prune_before; g++)); do
          bun /opt/happbucket/r2-envelope.ts delete "state-gen-${g}.tar.zst.enc" || true
        done
      fi
    fi
  else
    local blob_sha
    blob_sha="$(sha256sum "$archive_tmp" | awk '{print $1}')"
    blob_size="$(stat -c '%s' "$archive_tmp")"
    atomic_write_local_file "$archive_tmp" "${R2_LOCAL_DIR}/${blob_key}"
    rm -f "$archive_tmp"
    python3 - "$ptr_new" "$next_gen" "$blob_key" "$blob_sha" "$blob_size" <<'PY'
import json, os, sys
from datetime import datetime, timezone

out_path, gen, blob_key, sha, size = sys.argv[1:6]
payload = {
    "schema": "happbucket-node-state/1",
    "generation": int(gen),
    "blob_key": blob_key,
    "sha256": sha,
    "size_bytes": int(size),
    "created_at_utc": datetime.now(timezone.utc).isoformat(),
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")
    f.flush()
    os.fsync(f.fileno())
PY
    store_put_pointer_atomic "$ptr_new"
    rm -f "$ptr_new"
  fi

  local t_total_end
  t_total_end="$(now_ns)"
  record_timing "checkpoint_total_ms" "$t_total_start" "$t_total_end"
  log "Checkpoint complete: generation=${next_gen} blob=${blob_key} plaintext_size=${blob_size}B"
}

main() {
  local subcmd="${1:-}"
  shift || true
  case "$subcmd" in
    hydrate) cmd_hydrate "$@" ;;
    checkpoint) cmd_checkpoint "$@" ;;
    *)
      log "Usage: $0 {hydrate|checkpoint}"
      exit 2
      ;;
  esac
}

main "$@"
