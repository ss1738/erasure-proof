FROM rust:1.98.1-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# The caches make rebuilds compile only what changed.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked && cp target/release/erasure-proof /erasure-proof

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /erasure-proof /usr/local/bin/erasure-proof
# New volumes mounted here take over this ownership, so the service need not be root.
RUN install -d -o 10001 -g 10001 -m 0700 /data \
    /mnt/ep-sqlite /mnt/ep-sqlite/data /mnt/ep-sqlite/keystore /mnt/ep-sqlite/ledger
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["erasure-proof"]
CMD ["--state", "/data/erasure-store.json", "serve", "--bind", "0.0.0.0:8080"]
