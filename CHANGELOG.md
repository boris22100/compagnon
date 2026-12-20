# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le versionnage sémantique ([SemVer](https://semver.org/lang/fr/)).

## [Unreleased]

## [0.2.0] - 2026-12-20

### Added
- Refactoring modulaire du backend (`src/unifi.rs`, `src/audit.rs`, `src/blueprint.rs`, `src/db.rs`).
- Collecte lecture seule sur l'API d'intégration UniFi v1 (`/info`, `/sites`, `/devices`, `/devices/{id}/statistics/latest`, `/networks`, `/wifi/broadcasts`, `/clients`).
- Moteur d'audit « Plan cible vs Réalité » avec score de santé (0–100), règles expertes (équipements hors ligne, CPU/RAM, *TX retries*, densité SSID, Wi-Fi ouvert ou masqué, isolation invités, segmentation IoT, BSS Transition) et chemins exacts dans UniFi.
- Collecteur périodique en tâche de fond (`POLL_INTERVAL_SECS`, défaut 300 s) avec historique SQLite WAL et rétention glissante sur 30 jours.
- Nouveaux endpoints : `GET /api/unifi/snapshot`, `GET /api/audit`, `GET /api/history`, `GET /api/blueprint/latest`.
- Tableau de bord embarqué avec KPIs, inventaire, historique, vue JSON brut et bouton « Ré-auditer (Vérifier mes changements) ».
- Publication automatisée de l'image Docker vérifiée par Trivy sur GHCR (`ghcr.io/boris22100/compagnon`) et création automatique des GitHub Releases (`Latest`) sur tag `v*`.

### Changed
- `docker-compose.yml` consomme désormais l'image pré-compilée `ghcr.io/boris22100/compagnon:latest` (`docker compose pull`).
- Mise à jour des GitHub Actions (`actions/checkout@v7`, `docker/setup-buildx-action@v4`, `docker/build-push-action@v7`).

### Security
- Mise à jour de `rusqlite` (`0.32` -> `0.44`) corrigeant `RUSTSEC-2026-0459` (`CVE-2026-119375` sur `libsqlite3-sys`).
- Épinglage par SHA de commit pour `aquasecurity/trivy-action` (`v0.36.0`).

## [0.1.0] - 2026-12-20

### Added
- Socle backend Rust (`axum`, `tokio`, `reqwest`/`rustls`, `rusqlite` embarqué en WAL).
- Mode lecture seule avec test de connectivité vers `/proxy/network/integration/v1/sites`.
- Entonnoir de dimensionnement v0.1 (`POST /api/blueprint`) avec persistance SQLite et interface web embarquée.
- `Dockerfile` multi-stage non-root (`uid 10001`) et `docker-compose.yml` durci (`cap_drop: ALL`, `no-new-privileges`).
- Workflows GitHub Actions : CI Rust (`fmt`, `clippy`, `test`), scan Trivy, `cargo-audit`, Gitleaks et Dependabot.

[Unreleased]: https://github.com/boris22100/compagnon/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/boris22100/compagnon/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/boris22100/compagnon/releases/tag/v0.1.0
