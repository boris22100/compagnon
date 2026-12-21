<p align="center">
  <img src="frontend/public/logo.svg" alt="Compagnon UniFi" width="520">
</p>

# Compagnon UniFi

[![CI](https://github.com/boris22100/compagnon/actions/workflows/ci.yml/badge.svg)](https://github.com/boris22100/compagnon/actions/workflows/ci.yml)
[![Security & Vulnchecks](https://github.com/boris22100/compagnon/actions/workflows/security.yml/badge.svg)](https://github.com/boris22100/compagnon/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/boris22100/compagnon?label=release)](https://github.com/boris22100/compagnon/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Service web auto-hébergé en **Rust**, **Svelte 5** et **Docker** conçu comme compagnon **strictement lecture seule** pour les routeurs et contrôleurs UniFi Network.

> **Multilingue :** l'interface, les constats d'audit, la checklist, le plan cible et les exports Markdown sont disponibles en **Français**, **English** et **Español** (`FR | EN | ES`), avec thème sombre/clair et **zéro CDN**.

## Aperçu

| Audit en direct (FR) | Radio & Temps réel |
|---|---|
| ![Audit en direct](docs/screenshots/01-audit-fr.png) | ![Radio et temps réel](docs/screenshots/02-radio-fr.png) |

| Analytics & Tendances | Plan cible / Blueprint |
|---|---|
| ![Analytics](docs/screenshots/03-analytics-fr.png) | ![Plan cible](docs/screenshots/04-blueprint-fr.png) |

## Fonctionnalités clés

- **Audit en direct & Plan cible :** compare votre réseau réel à votre dimensionnement (nombre d'AP, VLANs/CIDR, SSID, matrice firewall, checklist auto-vérifiée).
- **Radio profonde & Temps réel :** canaux, largeurs, puissances TX, encombrement voisinage 2.4 GHz, clients faibles et flux WebSocket (radars DFS, roaming ping-pong, boucles IoT).
- **Sécurité réseau & règles ignorables :** détection UPnP, redirections de ports sensibles, appareils IoT sur le VLAN principal, lissage *TX Retries* et *snooze* des risques acceptés.
- **Analytics & Observabilité :** historique SQLite WAL, détection d'anomalies (EWMA / Z-score), suivi Avant/Après des changements, exports **Markdown / JSON**, alertes (Discord, ntfy, Gotify, Webhook) et endpoint Prometheus **`/metrics`**.
- **Durcissement natif :** authentification par session cookie HMAC-SHA256 (`__Host-`, `HttpOnly`, `SameSite=Strict`), anti brute-force & rate limiting, TLS UniFi strict (`UNIFI_CA_CERT`), conteneur non-root sans Node.js ni shell.

## Démarrage rapide (Docker Compose)

```bash
git clone https://github.com/boris22100/compagnon.git
cd compagnon
cp .env.example .env
# Renseignez UNIFI_URL, UNIFI_API_KEY, UNIFI_CA_CERT (ou UNIFI_INSECURE_TLS=true sur LAN) et APP_AUTH_PASSWORD
docker compose up -d
```

L'interface est accessible par défaut sur **`http://127.0.0.1:8080`** (ou avec `UNIFI_MOCK=true` pour tester sans matériel UniFi).

## Documentation (Wiki)

Toute la documentation détaillée est centralisée dans le **[Wiki GitHub](https://github.com/boris22100/compagnon/wiki)** :

- Installation, variables d'environnement (`.env.example`) et déploiement derrière reverse proxy (`TRUSTED_PROXIES`).
- Configuration du certificat CA local (`UNIFI_CA_CERT`) et du compte UniFi *View Only*.
- Référence des endpoints API, `/metrics` Prometheus et canaux d'alertes.

## Multi-architecture & vérification d'intégrité

L'image GHCR est publiée en multi-architecture (**`linux/amd64`** et **`linux/arm64`**) avec SBOM SPDX et attestations SLSA signées :

```bash
docker pull ghcr.io/boris22100/compagnon:latest
gh attestation verify oci://ghcr.io/boris22100/compagnon:latest --owner boris22100
```

## Sécurité & Licence

Consultez [SECURITY.md](SECURITY.md) pour la politique de sécurité et [CHANGELOG.md](CHANGELOG.md) pour l'historique des versions.  
Distribué sous licence [MIT](LICENSE).
