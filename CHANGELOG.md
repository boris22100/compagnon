# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le versionnage sémantique ([SemVer](https://semver.org/lang/fr/)).

## [Unreleased]

## [0.4.1] - 2026-12-21

### Fixed
- Compatibilité étendue de `NOTIFY_WEBHOOK_URL` : ajout du champ `text` (Mattermost, Slack, Rocket.Chat) et détection automatique des URLs de webhooks Discord pour éviter les erreurs `HTTP 400`.
- Inclusion du corps de réponse HTTP (tronqué à 200 caractères) dans les logs d'erreur de notification et dans `POST /api/notify/test` pour diagnostiquer instantanément un rejet distant.

## [0.4.0] - 2026-12-20

### Added
- **Alerting proactif (`src/notify.rs`) :** support de Discord, ntfy, Gotify et Webhook JSON générique avec filtre de sévérité (`ALERT_MIN_SEVERITY`), *cooldown* anti-spam (`ALERT_COOLDOWN_SECS`) et endpoint `POST /api/notify/test`.
- **Flux WebSocket temps réel UniFi (`src/ws.rs`) :** connexion `wss://.../events` (Classic API lecture seule) avec détection automatique des radars DFS, du *roaming ping-pong* (>= 4 bascules / 10 min), des boucles de déconnexion IoT (>= 5 déconnexions / 15 min) et des pertes de contact équipement, persistés 14 jours en SQLite (`GET /api/events`).
- **Observabilité & Exports (`src/metrics.rs`, `src/export.rs`) :** endpoint `GET /metrics` au format Prometheus/OpenMetrics (lu depuis SQLite sans solliciter le contrôleur) et téléchargement de rapports complets en Markdown ou JSON (`GET /api/export?format=md|json`).
- **Ergonomie & Vitrine Open-Source :** interface web réorganisée en 5 onglets, sélecteur multi-sites (`GET /api/sites`), mode démo `UNIFI_MOCK=true` et `HEALTHCHECK` Docker natif via `--healthcheck` (sans `curl`/`wget` dans l'image).

## [0.3.0] - 2026-12-20

### Added
- Connecteur Classic API optionnel en lecture seule (`/stat/device`, `/stat/sta`, `/stat/rogueap`) et règles d'audit radio profondes (canaux 1/6/11, largeur 20/40 MHz, puissance TX, occupation canal, clients faibles `< -75 dBm`, AP voisins).
- Module d'apprentissage continu (`src/analytics.rs`) : baselines glissantes EWMA 7j, détection d'anomalies Z-score, profil horaire et suivi Avant / Après des changements de configuration.
- Entonnoir v2 (étages, caméras, VLAN télétravail, PoE, mode Bridge), plan VLAN/CIDR, matrice firewall et checklist auto-vérifiée.
- Courbes SVG embarquées dans le tableau de bord.

## [0.2.0] - 2026-12-20

### Added
- Refactoring modulaire, collecte lecture seule sur l'API d'intégration UniFi v1, moteur d'audit « Plan cible vs Réalité », collecteur périodique SQLite WAL et publication automatisée GHCR + GitHub Releases (`Latest`).

### Security
- Mise à jour `rusqlite` `0.32` -> `0.44` (`RUSTSEC-2026-0459`) et épinglage par SHA de `aquasecurity/trivy-action`.

## [0.1.0] - 2026-12-20

### Added
- Socle backend Rust (`axum`, `tokio`, `reqwest`/`rustls`, `rusqlite` WAL), entonnoir v0.1 et workflows CI/sécurité.

[Unreleased]: https://github.com/boris22100/compagnon/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/boris22100/compagnon/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/boris22100/compagnon/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/boris22100/compagnon/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/boris22100/compagnon/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/boris22100/compagnon/releases/tag/v0.1.0
