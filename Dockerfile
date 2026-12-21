# Étape 1 : build du frontend Svelte 5 + TypeScript
FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS frontend-builder
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run check && npm run build

# Étape 2 : compilation des dépendances Rust + binaire (avec frontend embarqué)
FROM rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
COPY --from=frontend-builder /frontend/dist ./frontend/dist
RUN touch src/main.rs && cargo build --release --locked

# Étape 3 : runtime léger non-root (aucun Node.js ni curl dans l'image finale)
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /usr/sbin/nologin compagnon \
    && mkdir -p /data \
    && chown -R compagnon:compagnon /data

COPY --from=builder /app/target/release/compagnon /usr/local/bin/compagnon

USER compagnon
ENV PORT=8080 \
    DB_PATH=/data/compagnon.db \
    RUST_LOG=compagnon=info

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["/usr/local/bin/compagnon", "--healthcheck"]

LABEL org.opencontainers.image.source="https://github.com/boris22100/compagnon" \
      org.opencontainers.image.description="Compagnon web auto-hébergé en Rust (lecture seule) pour UniFi" \
      org.opencontainers.image.licenses="MIT"

ENTRYPOINT ["/usr/local/bin/compagnon"]
