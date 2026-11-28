# hAppBucket Cloudflare Container (Holochain 0.7.1 + S3 gateway)
# Target: Cloudflare Containers `standard-1` (linux/amd64, 4 GiB RAM, 8 GB disk)

FROM --platform=linux/amd64 oven/bun:1.3.14-slim

ENV HOLOCHAIN_VERSION=0.7.1
ENV HOLOCHAIN_AMD64_SHA256=0c14700874349c8417c4bfebfe845e7ab036757442e4388e50dd622bb3c89974

RUN apt-get update && apt-get install -y --no-install-recommends \
      sqlite3 \
      zstd \
      tar \
      python3 \
      ca-certificates \
      curl \
      procps \
    && curl -fsSL -o /usr/local/bin/holochain \
      "https://github.com/holochain/holochain/releases/download/holochain-${HOLOCHAIN_VERSION}/holochain-x86_64-unknown-linux-gnu" \
    && echo "${HOLOCHAIN_AMD64_SHA256}  /usr/local/bin/holochain" | sha256sum -c - \
    && chmod +x /usr/local/bin/holochain \
    && apt-get purge -y curl \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/happbucket/app
COPY package.json bun.lock /opt/happbucket/app/
RUN bun install --frozen-lockfile --production
COPY src /opt/happbucket/app/src
COPY dist/happbucket/happbucket.happ /opt/happbucket/happbucket.happ

WORKDIR /opt/happbucket
COPY cloudflare/container/entrypoint.sh /opt/happbucket/entrypoint.sh
COPY cloudflare/container/hydrate-and-run.sh /opt/happbucket/hydrate-and-run.sh
COPY cloudflare/container/r2-envelope.ts /opt/happbucket/r2-envelope.ts
COPY cloudflare/container/node-supervisor.ts /opt/happbucket/node-supervisor.ts

RUN chmod +x \
      /opt/happbucket/entrypoint.sh \
      /opt/happbucket/hydrate-and-run.sh \
      /opt/happbucket/r2-envelope.ts \
      /opt/happbucket/node-supervisor.ts \
    && mkdir -p /var/lib/happbucket/data /var/lib/happbucket/secrets /tmp/happbucket-stage

ENV MALLOC_ARENA_MAX=2
ENV HOLOCHAIN_DATA_DIR=/var/lib/happbucket/data
ENV ADMIN_PORT=4444
ENV GATEWAY_PORT=8080
ENV HAPPBUCKET_INTERNAL_PORT=8787
ENV HAPP_PATH=/opt/happbucket/happbucket.happ
ENV R2_BACKEND=s3-aead
ENV R2_BUCKET=happbucket-node-state
ENV R2_PREFIX=conductor-state
ENV MIN_FREE_BYTES=536870912
ENV ALLOW_FRESH_INIT=1
ENV ZSTD_LEVEL=1

EXPOSE 8080

ENTRYPOINT ["/opt/happbucket/entrypoint.sh"]
