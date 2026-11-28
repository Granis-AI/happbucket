#!/usr/bin/env bash
# Container entrypoint for Holochain 0.7.1 + hAppBucket S3 gateway
# Compatible with Cloudflare Containers Firecracker microVMs and Docker.

set -euo pipefail

log() {
  printf '[happbucket-entry %s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

# 1. Fail-closed swap check (Firecracker leaves memory.swap.max unset while SwapTotal == 0 kB)
check_no_swap() {
  local swap_total_kb="unknown"
  if [[ -r /proc/meminfo ]]; then
    swap_total_kb="$(awk '/^SwapTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo unknown)"
  fi

  local swap_max="unknown"
  if [[ -r /sys/fs/cgroup/memory.swap.max ]]; then
    swap_max="$(cat /sys/fs/cgroup/memory.swap.max 2>/dev/null || echo unknown)"
  fi

  if [[ "$swap_total_kb" == "0" || "$swap_max" == "0" ]]; then
    log "Swap guard OK (SwapTotal=${swap_total_kb} kB, memory.swap.max=${swap_max})"
    return 0
  fi

  log "FATAL (exit 78): swap must be disabled (SwapTotal=${swap_total_kb} kB, memory.swap.max=${swap_max})"
  exit 78
}

check_no_swap

# 2. Holochain 0.7.1 glibc malloc arena mitigation & runtime defaults
export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"
export HOLOCHAIN_DATA_DIR="${HOLOCHAIN_DATA_DIR:-/var/lib/happbucket/data}"
export MIN_FREE_BYTES="${MIN_FREE_BYTES:-536870912}"
ADMIN_PORT="${ADMIN_PORT:-4444}"
GATEWAY_PORT="${GATEWAY_PORT:-8080}"
HAPPBUCKET_INTERNAL_PORT="${HAPPBUCKET_INTERNAL_PORT:-8787}"
HAPP_PATH="${HAPP_PATH:-/opt/happbucket/happbucket.happ}"
PASSPHRASE_FILE="${PASSPHRASE_FILE:-/var/lib/happbucket/secrets/passphrase}"
CONDUCTOR_LOG="${CONDUCTOR_LOG:-${HOLOCHAIN_DATA_DIR}/conductor.log}"
READY_TIMEOUT_S="${READY_TIMEOUT_S:-300}"
READY_FILE="${READY_FILE:-/var/lib/happbucket/ready.json}"
HYDRATE_BIN="${HYDRATE_BIN:-/opt/happbucket/hydrate-and-run.sh}"
export TIMING_OUT="${TIMING_OUT:-/var/lib/happbucket/timing.kv}"

if [[ ! -r "$PASSPHRASE_FILE" && -n "${LAIR_PASSPHRASE:-}" ]]; then
  PASSPHRASE_FILE="/tmp/lair-passphrase"
  printf '%s\n' "$LAIR_PASSPHRASE" > "$PASSPHRASE_FILE"
  chmod 600 "$PASSPHRASE_FILE"
  unset LAIR_PASSPHRASE
fi

if [[ ! -r "$PASSPHRASE_FILE" ]]; then
  log "FATAL (exit 78): passphrase file missing and LAIR_PASSPHRASE unset"
  exit 78
fi

rm -f "$TIMING_OUT" /var/lib/happbucket/checkpoint-done /var/lib/happbucket/bridge-stopping "$READY_FILE"

now_ns() {
  python3 -c 'import time; print(time.monotonic_ns())'
}

record_kv() {
  local key="$1" start_ns="$2" end_ns="$3" ms
  ms="$(python3 -c "print(round(($end_ns - $start_ns) / 1e6, 3))")"
  printf '%s=%s\n' "$key" "$ms" >> "$TIMING_OUT"
}

ENTRY_START_NS="$(now_ns)"

# 3. Hydrate conductor + keystore state from R2/local checkpoint
"$HYDRATE_BIN" hydrate

# 4. Write conductor.yaml inside HOLOCHAIN_DATA_DIR/conductor
CONDUCTOR_ROOT="${HOLOCHAIN_DATA_DIR}/conductor"
mkdir -p /var/lib/happbucket "$CONDUCTOR_ROOT" "$(dirname "$CONDUCTOR_LOG")"
cat > /var/lib/happbucket/conductor.yaml <<YAML
data_root_path: ${CONDUCTOR_ROOT}
keystore:
  type: lair_server_in_proc
admin_interfaces:
  - driver:
      type: websocket
      port: ${ADMIN_PORT}
      allowed_origins: happbucket-gateway
      danger_bind_addr: 127.0.0.1
YAML

touch "$CONDUCTOR_LOG"
FROM_LINE=$(( $(wc -l < "$CONDUCTOR_LOG") + 1 ))
printf -- '--- start %s\n' "$(date -u +%FT%TZ)" >> "$CONDUCTOR_LOG"

BOOT_START_NS="$(now_ns)"
holochain --piped -c /var/lib/happbucket/conductor.yaml < "$PASSPHRASE_FILE" >> "$CONDUCTOR_LOG" 2>&1 &
CONDUCTOR_PID=$!

SUPERVISOR_PID=""
GATEWAY_PID=""
SHUTDOWN_REQUESTED=0

shutdown_handler() {
  if [[ "$SHUTDOWN_REQUESTED" -eq 1 ]]; then
    return 0
  fi
  SHUTDOWN_REQUESTED=1
  trap - SIGTERM SIGINT
  log "Shutdown signal received; stopping processes (supervisor=${SUPERVISOR_PID:-none}, gateway=${GATEWAY_PID:-none}, holochain=${CONDUCTOR_PID})..."
  for pid in "$SUPERVISOR_PID" "$GATEWAY_PID" "$CONDUCTOR_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [[ -f /var/lib/happbucket/checkpoint-done ]]; then
    log "Checkpoint already completed by supervisor; exiting 0"
    exit 0
  fi
  log "Running shutdown R2 checkpoint..."
  "$HYDRATE_BIN" checkpoint
  log "Shutdown checkpoint complete; exiting 0"
  exit 0
}

trap shutdown_handler SIGTERM SIGINT

# 5. Wait for "Conductor ready." + 127.0.0.1:${ADMIN_PORT} TCP listen
READY_DEADLINE_S=$(( $(date +%s) + READY_TIMEOUT_S ))
while true; do
  if tail -n +"$FROM_LINE" "$CONDUCTOR_LOG" | grep -q "Conductor ready."; then
    break
  fi
  if ! kill -0 "$CONDUCTOR_PID" 2>/dev/null; then
    log "FATAL: holochain exited before becoming ready; last 40 log lines:"
    tail -n +"$FROM_LINE" "$CONDUCTOR_LOG" | tail -n 40 >&2 || true
    exit 1
  fi
  if [[ "$(date +%s)" -ge "$READY_DEADLINE_S" ]]; then
    log "FATAL: conductor did not become ready within ${READY_TIMEOUT_S}s"
    kill -TERM "$CONDUCTOR_PID" 2>/dev/null || true
    exit 1
  fi
  sleep 0.05
done

python3 - "$ADMIN_PORT" "$CONDUCTOR_PID" <<'PY'
import os, socket, sys, time

port = int(sys.argv[1])
pid = int(sys.argv[2])
deadline = time.monotonic() + 10.0
while time.monotonic() < deadline:
    try:
        os.kill(pid, 0)
    except OSError:
        raise SystemExit("holochain process died while waiting for admin TCP listen")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        s.connect(("127.0.0.1", port))
        s.close()
        sys.exit(0)
    except OSError:
        s.close()
        time.sleep(0.05)
raise SystemExit(f"Timed out waiting for 127.0.0.1:{port} TCP listen")
PY

BOOT_END_NS="$(now_ns)"
record_kv "conductor_boot_ms" "$BOOT_START_NS" "$BOOT_END_NS"

# 6. Start happbucket S3 gateway against the live Holochain conductor
GW_START_NS="$(now_ns)"
(
  cd /opt/happbucket/app
  exec bun src/cli.ts serve \
    --host 127.0.0.1 \
    --port "$HAPPBUCKET_INTERNAL_PORT" \
    --data "${HOLOCHAIN_DATA_DIR}/blobs" \
    --blob-driver "${HAPPBUCKET_BLOB_DRIVER:-r2}" \
    --admin-url "ws://127.0.0.1:${ADMIN_PORT}" \
    --happ "$HAPP_PATH"
) &
GATEWAY_PID=$!

python3 - "$HAPPBUCKET_INTERNAL_PORT" "$GATEWAY_PID" <<'PY'
import os, sys, time, urllib.request

port = int(sys.argv[1])
pid = int(sys.argv[2])
deadline = time.monotonic() + 75.0
url = f"http://127.0.0.1:{port}/health"
while time.monotonic() < deadline:
    try:
        os.kill(pid, 0)
    except OSError:
        raise SystemExit("happbucket serve exited before /health became ready")
    try:
        with urllib.request.urlopen(url, timeout=1.0) as resp:
            if resp.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.05)
raise SystemExit(f"Timed out waiting for {url}")
PY

GW_END_NS="$(now_ns)"
record_kv "gateway_ready_ms" "$GW_START_NS" "$GW_END_NS"
READY_END_NS="$(now_ns)"

# 7. Write ready receipt + telemetry
METRICS_JSON="$(python3 - "$ENTRY_START_NS" "$BOOT_START_NS" "$BOOT_END_NS" "$READY_END_NS" "$CONDUCTOR_PID" "$GATEWAY_PID" "$ADMIN_PORT" "$TIMING_OUT" <<'PY'
import json, os, sys

entry_ns, boot_ns, boot_end_ns, ready_end_ns = map(int, sys.argv[1:5])
pid, gateway_pid, admin_port = map(int, sys.argv[5:8])
timing_out = sys.argv[8]

conductor_boot_ms = round((boot_end_ns - boot_ns) / 1e6, 3)
total_cold_wake_ms = round((ready_end_ns - entry_ns) / 1e6, 3)

status = {}
status_path = f"/proc/{pid}/status"
if os.path.exists(status_path):
    with open(status_path, "r", encoding="utf-8") as f:
        for line in f:
            if ":" in line:
                k, v = line.split(":", 1)
                status[k.strip()] = v.strip()

def parse_kib(val):
    if not val:
        return None
    parts = val.split()
    return int(parts[0]) if parts and parts[0].isdigit() else None

payload = {
    "pid": pid,
    "gateway_pid": gateway_pid,
    "admin_port": admin_port,
    "conductor_boot_ms": conductor_boot_ms,
    "total_cold_wake_ms": total_cold_wake_ms,
    "vm_rss_kib": parse_kib(status.get("VmRSS")),
    "vm_hwm_kib": parse_kib(status.get("VmHWM")),
    "rss_anon_kib": parse_kib(status.get("RssAnon")),
    "threads": int(status["Threads"]) if status.get("Threads", "").isdigit() else None,
}

if timing_out:
    with open(timing_out, "a", encoding="utf-8") as f:
        f.write(f"total_cold_wake_ms={total_cold_wake_ms}\n")
        for key in ("vm_rss_kib", "vm_hwm_kib", "rss_anon_kib"):
            if payload[key] is not None:
                f.write(f"{key}={payload[key]}\n")

print(json.dumps(payload))
PY
)"

mkdir -p "$(dirname "$READY_FILE")"
printf '%s\n' "$METRICS_JSON" > "${READY_FILE}.tmp.$$"
mv -f "${READY_FILE}.tmp.$$" "$READY_FILE"
log "Node ready (conductor=${CONDUCTOR_PID}, gateway=${GATEWAY_PID}): ${METRICS_JSON}"

export CONDUCTOR_PID GATEWAY_PID
bun /opt/happbucket/node-supervisor.ts &
SUPERVISOR_PID=$!

# 8. Wait on conductor until SIGTERM or checkpoint-and-stop
set +e
wait "$CONDUCTOR_PID"
RC=$?
set -e

if [[ -f /var/lib/happbucket/bridge-stopping ]]; then
  log "Supervisor initiated stop+checkpoint; waiting cleanly..."
  for pid in "$SUPERVISOR_PID" "$GATEWAY_PID"; do
    if [[ -n "$pid" ]]; then
      wait "$pid" 2>/dev/null || true
    fi
  done
  exit 0
fi

if [[ "$SHUTDOWN_REQUESTED" -eq 0 ]]; then
  log "FATAL: holochain exited unexpectedly (rc=${RC}); refusing to checkpoint potentially unhealthy exit"
  for pid in "$SUPERVISOR_PID" "$GATEWAY_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
  exit "${RC:-1}"
fi
