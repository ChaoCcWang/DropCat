# syntax=docker/dockerfile:1.7
FROM rust:1-bookworm AS builder

WORKDIR /src
COPY crates/dropcat-relay-proto/Cargo.toml crates/dropcat-relay-proto/Cargo.toml
COPY crates/dropcat-relay-proto/src crates/dropcat-relay-proto/src
COPY crates/dropcat-relay/Cargo.toml crates/dropcat-relay/Cargo.toml
COPY crates/dropcat-relay/Cargo.lock crates/dropcat-relay/Cargo.lock
COPY crates/dropcat-relay/src crates/dropcat-relay/src

RUN cargo build --release --locked --manifest-path crates/dropcat-relay/Cargo.toml

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home dropcat

COPY --from=builder /src/crates/dropcat-relay/target/release/dropcat-relay /usr/local/bin/dropcat-relay

USER dropcat
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8443/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/dropcat-relay"]
CMD ["--listen", "0.0.0.0:8443"]
