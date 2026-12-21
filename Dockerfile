# Étape 1 : build du frontend Svelte 5 + TypeScript
FROM node:24-bookworm-slim AS frontend-builder
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run check && npm run build

# Étape 2 : compilation des dépendances Rust + binaire (avec frontend embarqué)
FROM rust:1-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
COPY --from=frontend-builder /frontend/dist ./frontend/dist
RUN touch src/main.rs && cargo build --release --locked

# Étape 3 : runtime léger non-root (aucun Node.js ni curl dans l'image finale)
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get upgrade -y \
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
