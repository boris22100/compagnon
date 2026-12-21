# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et le versionnage sémantique ([SemVer](https://semver.org/lang/fr/)).

## [Unreleased]

## [0.7.3] - 2026-12-21

### Improved
- **Diagnostic réseau / TLS (`src/unifi.rs`) :** journalisation de la chaîne d'erreur `source()` complète de `reqwest` (`error sending request | cause: ...`) sur l'API v1 et Classic API afin d'identifier immédiatement les erreurs DNS, TCP, timeout ou TLS (`rustls` / `webpki`).

## [0.7.2] - 2026-12-21

### Security
- **TLS UniFi strict par défaut (CWE-295) :** `UNIFI_INSECURE_TLS` passe à `false` par défaut, support d'une CA locale PEM via `UNIFI_CA_CERT` (HTTP + WebSocket WSS) et avertissement explicite au démarrage si `UNIFI_INSECURE_TLS=true`.
- **Anti brute-force & anti-spoofing (CWE-348) :** verrouillage et rate limiting indexés sur l'IP TCP *peer* ; `X-Forwarded-*` / `X-Real-IP` honorés uniquement si le *peer* correspond à `TRUSTED_PROXIES`.
- **Sessions HMAC-SHA256 :** les jetons ne sont plus stockés en clair dans SQLite (`auth_sessions`) ; toute rotation de `APP_AUTH_PASSWORD` révoque immédiatement les sessions (purge au démarrage + option `PURGE_SESSIONS_ON_STARTUP=true`).
- **Anti-DoS mémoire & amplification :** map de lockout bornée (`1000` entrées FIFO), rate limiter par IP (`RATE_LIMIT_RPM`, endpoints lourds plafonnés à `30/min`) et cache court du snapshot UniFi (`SNAPSHOT_CACHE_SECS=15`).
- **Durcissement HTTP complémentaire :** `LISTEN_IP` / `BIND_IP` honoré par le binaire (`127.0.0.1` par défaut hors Docker) avec avertissement si auth désactivée hors loopback ; `/api/health` réduit à `{"status":"ok"}` (+ `/api/status` authentifié) ; décodeur Base64 remplacé par la crate auditée `base64` ; vérification `Origin`/`Referer` sur les requêtes mutantes ; préfixe de cookie `__Host-` + `Secure` (`COOKIE_SECURE`) ; avertissement si `NOTIFY_*_URL` est en `http://`.
- **Supply chain :** épinglage par SHA de toutes les GitHub Actions (`ci.yml`, `security.yml`), épinglage par digest `@sha256:...` des images de base dans `Dockerfile` sans `apt-get upgrade -y`, et visibilité Trivy sur les CVE *unfixed*.

### Changed
- **Documentation :** `README.md` simplifié mettant en avant la disponibilité **FR / EN / ES** et renvoyant vers le **Wiki GitHub** ; mise à jour de `SECURITY.md` et `.env.example`.

## [0.7.1] - 2026-12-21

### Fixed
- **Localisation backend complète (FR / EN / ES) :** traduction dynamique des constats d'audit (`src/audit.rs`), des preuves de checklist et du plan cible recommandé (`src/blueprint.rs`) via `?lang=fr|en|es` sur `/api/audit`, `/api/blueprint`, `/api/blueprint/latest` et `/api/export`.
- **Switch de langue temps réel :** rechargement automatique de l'audit et du plan cible lors du changement `FR | EN | ES`, avec traduction des badges de sévérité, catégories, verdicts et métriques Analytics.

## [0.7.0] - 2026-12-21

### Added
- **Interface multilingue FR / EN / ES :** switch instantané `FR | EN | ES` sur la page de connexion et dans la barre d'outils (détection automatique de la langue navigateur, persistance `localStorage`, zéro dépendance externe / zéro CDN), couvrant l'ensemble des 5 onglets et formulaires.
- **Export Markdown multilingue (`src/export.rs`) :** prise en charge du paramètre `?lang=fr|en|es` sur `GET /api/export`.

### Changed
- Modernisation complète des composants Svelte 5 : remplacement des directives `class:` et `{@const}` dépréciées par la syntaxe native Svelte 5 (`0 errors, 0 warnings` sous `svelte-check` / Vite 8).

## [0.6.4] - 2026-12-21

### Fixed
- **Classic API `api.err.NoSiteContext` :** résolution automatique du slug interne de site depuis `GET /api/self/sites` (avec correspondance insensible à la casse sur `name` / `desc` et repli sur l'unique site disponible), partagée entre la collecte REST et le flux WebSocket.
- **Anti-tempête `401` / `429` :** authentification Classic *single-flight* sous verrou, transmission de l'en-tête `X-CSRF-Token`, filtrage des cookies vides, aucun re-login sur `NoSiteContext` / `NoPermission`, pause automatique `Retry-After` en cas de `HTTP 429` et journalisation du corps d'erreur HTTP.
- **WebSocket UniFi (`src/ws.rs`) :** vrai *backoff* exponentiel (reset uniquement après 60 s de connexion stable, plafond 300 s) et journalisation des trames `Close` du serveur.

## [0.6.3] - 2026-12-21

### Added
- **Sessions persistantes en SQLite (`auth_sessions`) :** option **« Conserver la session active (30 jours) »** sur l'écran de connexion ; les sessions survivent aux redémarrages du conteneur.

### Changed
- Écran de connexion épuré : suppression des mentions techniques sous le bouton *Se connecter*.

### Fixed
- **Enrichissement des clients (`SSID & Bande`, `AP`, `Signal`, `Réseau`) :** normalisation des adresses MAC, repli par adresse IP, repli sur `rssi` / canal et journalisation explicite si `stat/sta` renvoie une erreur.

## [0.6.2] - 2026-12-21

### Added
- **Page d'authentification dédiée (`LoginView.svelte`) :** écran de connexion avec identité **Compagnon UniFi**, sessions par cookie `HttpOnly` / `SameSite=Strict` (jeton 256 bits `/dev/urandom`) et bouton de déconnexion (`GET /api/auth/status`, `POST /api/auth/login`, `POST /api/auth/logout`).
- **Protection anti brute-force & anti-injection :** verrouillage par IP après 5 échecs sur 15 minutes (`HTTP 429` + `Retry-After`), délai anti-timing (300 ms) et rejet des caractères de contrôle / entrées trop longues (`> 128` octets).
- **Thème sombre / clair :** bascule instantanée disponible sur l'écran de connexion et dans la barre d'outils, persistée dans `localStorage`.

## [0.6.1] - 2026-12-21

### Added
- **Durcissement HTTP (`src/http_security.rs`) :** ajout systématique des en-têtes `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy` et `Cache-Control: no-store` sur l'API et `/metrics`.
- **Authentification optionnelle en temps constant :** protection HTTP Basic sur l'UI/API via `APP_AUTH_USER` / `APP_AUTH_PASSWORD` et protection Bearer dédiée sur `/metrics` via `METRICS_TOKEN` (`/api/health` conservé libre pour le `HEALTHCHECK` Docker).
- **Distribution Docker multi-arch (`linux/amd64` + `linux/arm64`) :** builds natifs sur runners GitHub dédiés, scan Trivy bloquant par architecture avant publication, index OCI fusionné.
- **Supply chain & SBOM :** génération de SBOM SPDX (`sbom-amd64.spdx.json`, `sbom-arm64.spdx.json`) attachés aux GitHub Releases et attestations cryptographiques Sigstore (`actions/attest-sbom` + `actions/attest-build-provenance` + attestations BuildKit OCI).

### Fixed
- Ajustement du `viewBox` de `frontend/public/logo.svg` (`560×112`) pour éviter la troncature du sous-titre sur la page GitHub.

## [0.6.0] - 2026-12-21

### Added
- **Règles ignorables (*snooze*) :** possibilité d'ignorer/accepter un constat d'audit (motif + expiration 7j / 30j / 90j ou permanent) persisté dans SQLite (`muted_findings`), exclu du malus de score et des alertes proactives, avec endpoints `GET /api/mutes`, `POST /api/mutes` et `DELETE /api/mutes/{finding_id}`.
- **Audit sécurité réseau (`src/security.rs`) :** lecture en mode lecture seule de `rest/setting` (détection UPnP actif), `rest/portforward` (alerte critique sur exposition directe de ports sensibles `21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379`) et détection heuristique des objets IoT placés sur le réseau principal (via nom et fabricant `OUI`).
- **Lissage des *TX Retries* :** moyenne glissante sur les 3 derniers relevés pour absorber les pics ponctuels (`15–25%`) sans faire osciller le score ni déclencher d'alertes intempestives.
- **Interface Svelte 5 :** boutons **Ignorer / Réactiver** inline, filtre *Ignorés*, panneau **Sécurité réseau & exposition WAN**, KPI *TX Retries* lissé et enrichissement réseau/fabricant (`OUI`) dans la table clients.

## [0.5.1] - 2026-12-21

### Added
- Identité visuelle complète : icône applicative vectorielle (`favicon.svg`), icône mobile/tablette (`apple-touch-icon.png` 180×180), manifeste web (`manifest.json`) et logo produit (`logo.svg`).
- Intégration du logo dans l'en-tête de l'interface Svelte et en bannière du `README.md`.

## [0.5.0] - 2026-12-21

### Added
- **Refonte complète du frontend en Svelte 5 + TypeScript + Vite :** interface modulaire embarquée dans le binaire Rust via `rust-embed` (aucune dépendance Node.js dans l'image Docker finale).
- **Vues détaillées par AP / équipement :** cartes dédiées avec jauges CPU, RAM et *TX retries*, état firmware et radios Classic corrélées par borne.
- **Vue détaillée par client :** enrichissement du signal Wi-Fi (dBm), SSID, bande et AP via Classic API (`stat/sta`), avec recherche temps réel, filtres (Wi-Fi / Filaire / Faible `< -75 dBm`) et tri par pire signal.
- **Visualisations enrichies :** anneau de score SVG, filtres sur les constats et la checklist, sparklines SVG interactifs avec infobulle au survol (score, clients, *TX retries*), encombrement voisinage 2,4 GHz (`1 / 6 / 11`), profil horaire 24 h UTC et mode actualisation auto (60 s).

### Changed
- `Dockerfile` multi-stage en 3 étapes (`node:24-bookworm-slim` -> `rust:1-bookworm` -> `debian:bookworm-slim`).
- Suppression de l'ancien fichier statique unique `static/index.html` au profit de `frontend/` et `src/assets.rs`.
- Ajout de la vérification `svelte-check` + build Vite dans la CI et suivi Dependabot pour `/frontend`.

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

[Unreleased]: https://github.com/boris22100/compagnon/compare/v0.7.3...HEAD
[0.7.3]: https://github.com/boris22100/compagnon/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/boris22100/compagnon/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/boris22100/compagnon/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/boris22100/compagnon/compare/v0.6.4...v0.7.0
[0.6.4]: https://github.com/boris22100/compagnon/compare/v0.6.3...v0.6.4
[0.6.3]: https://github.com/boris22100/compagnon/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/boris22100/compagnon/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/boris22100/compagnon/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/boris22100/compagnon/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/boris22100/compagnon/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/boris22100/compagnon/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/boris22100/compagnon/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/boris22100/compagnon/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/boris22100/compagnon/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/boris22100/compagnon/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/boris22100/compagnon/releases/tag/v0.1.0
