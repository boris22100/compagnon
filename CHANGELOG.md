# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le versionnage sémantique ([SemVer](https://semver.org/lang/fr/)).

## [Unreleased]

## [0.1.0] - 2026-12-20

### Added
- Socle backend Rust (`axum`, `tokio`, `reqwest`/`rustls`, `rusqlite` embarqué en WAL).
- Mode lecture seule avec test de connectivité vers l'API d'intégration locale UniFi (`/proxy/network/integration/v1/sites`).
- Entonnoir de dimensionnement v0.1 (`POST /api/blueprint`) avec persistance SQLite et interface web embarquée.
- `Dockerfile` multi-stage non-root (`uid 10001`) et `docker-compose.yml` durci (`cap_drop: ALL`, `no-new-privileges`).
- Workflows GitHub Actions : CI Rust (`fmt`, `clippy`, `test`), build Docker + Trivy, `cargo-audit`, Gitleaks, Trivy FS et Dependabot.
