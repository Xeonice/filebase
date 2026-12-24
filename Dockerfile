# Multi-stage Dockerfile building static-style slim images for filebase-server and filebase-worker.
FROM rust:1.99-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock* ./
COPY migrations ./migrations
COPY crates ./crates

RUN cargo build --release --workspace --bins

FROM debian:bookworm-slim AS server
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/filebase-server /usr/local/bin/filebase-server
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/filebase-server"]

FROM debian:bookworm-slim AS worker
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/filebase-worker /usr/local/bin/filebase-worker
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/filebase-worker"]
