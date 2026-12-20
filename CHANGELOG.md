# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le versionnage sémantique ([SemVer](https://semver.org/lang/fr/)).

## [Unreleased]

## [0.3.0] - 2026-12-20

### Added
- Connecteur **Classic API** optionnel en lecture seule (`UNIFI_CLASSIC_USER` / `UNIFI_CLASSIC_PASSWORD`, compte local *View Only*) interrogeant `/stat/device`, `/stat/sta` et `/stat/rogueap` avec gestion automatique de session cookie (UniFi OS et contrôleur autonome).
- Nouvelles règles d'audit radio profondes : largeur 40 MHz en 2.4 GHz, canaux non orthogonaux hors `1/6/11`, puissance TX en `Auto`, occupation canal `>= 70 %`, clients faibles (`< -75 dBm`) et suggestion du canal 2.4 GHz le moins encombré selon les AP voisins.
- Module d'apprentissage continu (`src/analytics.rs`) et endpoint `GET /api/analytics` : *baselines* glissantes **EWMA** sur 7 jours, détection d'anomalies par **Z-score**, profil horaire de congestion et détection automatique des changements de configuration avec calcul d'impact **Avant / Après** (`config_changes`).
- Entonnoir de dimensionnement **v2** (étages, caméras, VLAN télétravail, câblage PoE, mode Bridge box opérateur), table VLAN/CIDR, matrice firewall inter-VLAN et **checklist d'installation auto-vérifiée** en direct contre le contrôleur.
- Courbes SVG embarquées (score de santé et clients actifs) et sections dédiées dans le tableau de bord web.

### Changed
- Migrations SQLite idempotentes sur `audit_snapshots` et rétro-compatibilité totale avec les plans cibles enregistrés en `v0.1` / `v0.2`.
- Nettoyage du `README.md` pour rester centré sur l'installation, l'usage et l'API.

## [0.2.0] - 2026-12-20

### Added
- Refactoring modulaire du backend (`src/unifi.rs`, `src/audit.rs`, `src/blueprint.rs`, `src/db.rs`).
- Collecte lecture seule sur l'API d'intégration UniFi v1 (`/info`, `/sites`, `/devices`, `/devices/{id}/statistics/latest`, `/networks`, `/wifi/broadcasts`, `/clients`).
- Moteur d'audit « Plan cible vs Réalité » avec score de santé (0–100) et chemins exacts dans UniFi.
- Collecteur périodique en tâche de fond (`POLL_INTERVAL_SECS`) avec historique SQLite WAL et rétention glissante sur 30 jours.
- Publication automatisée de l'image Docker vérifiée par Trivy sur GHCR et création automatique des GitHub Releases (`Latest`) sur tag `v*`.

### Security
- Mise à jour de `rusqlite` (`0.32` -> `0.44`) corrigeant `RUSTSEC-2026-0459` (`CVE-2026-119375`).
- Épinglage par SHA de commit pour `aquasecurity/trivy-action` (`v0.36.0`).

## [0.1.0] - 2026-12-20

### Added
- Socle backend Rust (`axum`, `tokio`, `reqwest`/`rustls`, `rusqlite` WAL), entonnoir v0.1 et workflows CI/sécurité.

[Unreleased]: https://github.com/boris22100/compagnon/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/boris22100/compagnon/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/boris22100/compagnon/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/boris22100/compagnon/releases/tag/v0.1.0
