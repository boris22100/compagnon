# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le versionnage sémantique ([SemVer](https://semver.org/lang/fr/)).

## [Unreleased]

## [0.2.0] - 2026-12-20

### Added
- Refactoring modulaire (`src/unifi.rs`, `src/audit.rs`, `src/blueprint.rs`, `src/db.rs`).
- Collecte lecture seule sur l'API d'intégration UniFi v1 (`/info`, `/sites`, `/devices`, `/devices/{id}/statistics/latest`, `/networks`, `/wifi/broadcasts`, `/clients`).
- Moteur d'audit « Plan cible vs Réalité » et règles expertes (équipements hors ligne, CPU/RAM, TX retries, surcharge SSID, sécurité Wi-Fi, isolation invités, segmentation IoT) avec score de santé 0-100 et chemins exacts UniFi.
- Collecteur périodique en tâche de fond (`POLL_INTERVAL_SECS`, défaut 300 s) avec historique SQLite WAL et rétention glissante 30 jours.
- Nouveaux endpoints : `GET /api/unifi/snapshot`, `GET /api/audit`, `GET /api/history`, `GET /api/blueprint/latest`.
- Tableau de bord embarqué avec bouton « Ré-auditer (Vérifier mes changements) », vue inventaire et historique.
- Publication automatique de l'image Docker vérifiée par Trivy sur GHCR (`ghcr.io/boris22100/compagnon`).

## [0.1.0] - 2026-12-20

### Added
- Socle backend Rust (`axum`, `tokio`, `reqwest`/`rustls`, `rusqlite` embarqué en WAL).
- Mode lecture seule avec test de connectivité vers l'API d'intégration locale UniFi (`/proxy/network/integration/v1/sites`).
- Entonnoir de dimensionnement v0.1 (`POST /api/blueprint`) avec persistance SQLite et interface web embarquée.
- `Dockerfile` multi-stage non-root (`uid 10001`) et `docker-compose.yml` durci (`cap_drop: ALL`, `no-new-privileges`).
- Workflows GitHub Actions : CI Rust (`fmt`, `clippy`, `test`), build Docker + Trivy, `cargo-audit`, Gitleaks, Trivy FS et Dependabot.
