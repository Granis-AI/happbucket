#!/usr/bin/env bash
# Job-level check for the published quickstart (README "Try it" and happbucket.com/start): start the
# gateway the way the page says and drive it with the real AWS CLI and Bun's S3 client through a
# person's whole first session. Fails on the first broken step.
# Requires: bun, aws (2.13 or newer), openssl. Run from the repository root: bun run check:quickstart
set -euo pipefail
set -m

WORK="$(mktemp -d)"
PORT="${QUICKSTART_PORT:-43198}"
export AWS_ACCESS_KEY_ID="dev-$(openssl rand -hex 4)"
export AWS_SECRET_ACCESS_KEY="$(openssl rand -hex 20)"
export AWS_ENDPOINT_URL="http://127.0.0.1:${PORT}" AWS_DEFAULT_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true

start_gateway() {
  bun run happbucket dev --port "$PORT" --data "$WORK/data" > "$WORK/gateway.log" 2>&1 &
  for _ in $(seq 1 80); do curl -sf "$AWS_ENDPOINT_URL/health" > /dev/null && return 0; sleep 0.1; done
  echo "FAIL: gateway did not start"; cat "$WORK/gateway.log"; exit 1
}
stop_gateway() {
  kill %1 2>/dev/null || true
  wait %1 2>/dev/null || true
  for _ in $(seq 1 50); do curl -sf "$AWS_ENDPOINT_URL/health" > /dev/null || return 0; sleep 0.1; done
  echo "FAIL: gateway still answering after kill %1"; exit 1
}
trap 'kill %1 2>/dev/null || true; rm -rf "$WORK"' EXIT
step() { printf '[%s] %s\n' "$1" "$2"; }

start_gateway
grep -q "is serving S3 at $AWS_ENDPOINT_URL" "$WORK/gateway.log"
if grep -q "$AWS_SECRET_ACCESS_KEY" "$WORK/gateway.log"; then echo "FAIL: gateway printed the secret"; exit 1; fi
step 1/12 "gateway started with 'bun run happbucket dev &', secret not printed"

echo "hello bucket" > "$WORK/hello.txt"
head -c 9000000 /dev/urandom > "$WORK/big.bin"
aws s3 mb s3://demo > /dev/null
aws s3 cp "$WORK/hello.txt" s3://demo/hello.txt --no-progress > /dev/null
aws s3 cp "$WORK/big.bin" s3://demo/media/big.bin --no-progress > /dev/null
step 2/12 "bucket created, 13 B and 9 MB objects uploaded (multipart)"

[ "$(aws s3 ls s3://demo --recursive | wc -l | tr -d ' ')" = "2" ]
step 3/12 "listing shows 2 objects"

aws s3 cp s3://demo/media/big.bin "$WORK/big.out" --no-progress > /dev/null
cmp "$WORK/big.bin" "$WORK/big.out"
step 4/12 "download is byte-identical"

aws s3api get-object --bucket demo --key media/big.bin --range bytes=4194000-4195000 "$WORK/range.out" > /dev/null
cmp <(dd if="$WORK/big.bin" bs=1 skip=4194000 count=1001 2>/dev/null) "$WORK/range.out"
step 5/12 "range read across a 4 MiB chunk boundary returns the exact bytes"

[ "$(curl -sf "$(aws s3 presign s3://demo/hello.txt --expires-in 60)")" = "hello bucket" ]
step 6/12 "presigned URL reads without credentials"

# The code sample from the docs, with only the port made configurable.
cat > "$WORK/hello.ts" <<TS
import { S3Client } from "bun";

const s3 = new S3Client({
  endpoint: "$AWS_ENDPOINT_URL",
  bucket: "demo",
  region: "us-east-1",
  accessKeyId: process.env.AWS_ACCESS_KEY_ID,
  secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
});

await s3.write("notes/hello.txt", "hello");
console.log(await s3.file("notes/hello.txt").text()); // hello
TS
[ "$(bun "$WORK/hello.ts")" = "hello" ]
step 7/12 "Bun's S3 client writes and reads back"

BEFORE=$(du -sk "$WORK/data" | cut -f1)
aws s3 rm s3://demo/media/big.bin > /dev/null
AFTER=$(du -sk "$WORK/data" | cut -f1)
[ "$AFTER" -lt $((BEFORE / 10)) ]
step 8/12 "delete freed the object's data on disk (${BEFORE} KB -> ${AFTER} KB)"

if AWS_SECRET_ACCESS_KEY=wrong-secret-wrong-secret aws s3 ls s3://demo > /dev/null 2>&1; then echo "FAIL: wrong secret accepted"; exit 1; fi
step 9/12 "a wrong secret is refused"

if grep -rqF "$AWS_SECRET_ACCESS_KEY" "$WORK/data" "$WORK/gateway.log"; then echo "FAIL: secret found on disk"; exit 1; fi
step 10/12 "the secret is in neither the data folder nor the log"

# A second start on the same data folder must be refused without touching the running gateway's data.
aws s3 cp "$WORK/hello.txt" s3://demo/keep.txt --no-progress > /dev/null
if bun run happbucket dev --port "$((PORT + 1))" --data "$WORK/data" > "$WORK/second.log" 2>&1; then echo "FAIL: second gateway started on a folder in use"; exit 1; fi
grep -q "in use by a running gateway" "$WORK/second.log"
if bun run happbucket dev --port "$PORT" --data "$WORK/data" > "$WORK/third.log" 2>&1; then echo "FAIL: second gateway started on a port in use"; exit 1; fi
[ "$(aws s3 cp s3://demo/keep.txt - 2>/dev/null)" = "hello bucket" ]
step 11/12 "a second start on the same folder or port is refused and the running gateway keeps its data"

stop_gateway
start_gateway
[ "$(find "$WORK/data" -type f ! -name '.happbucket-dev' ! -name 'refs.json' | wc -l | tr -d ' ')" = "0" ]
if aws s3 ls s3://demo > /dev/null 2>&1; then echo "FAIL: bucket survived a restart"; exit 1; fi
stop_gateway
step 12/12 "kill %1 stops it; a restart is a clean slate (no stale data, empty index)"
echo "quickstart check: pass"
