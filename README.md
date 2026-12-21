<p align="center">
  <img src="frontend/public/logo.svg" alt="Compagnon UniFi" width="520" />
</p>

# Compagnon UniFi

[![CI](https://github.com/boris22100/compagnon/actions/workflows/ci.yml/badge.svg)](https://github.com/boris22100/compagnon/actions/workflows/ci.yml)
[![Security](https://github.com/boris22100/compagnon/actions/workflows/security.yml/badge.svg)](https://github.com/boris22100/compagnon/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/boris22100/compagnon)](https://github.com/boris22100/compagnon/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Service web auto-hébergé en **Rust** et **Docker** conçu comme compagnon **lecture seule** pour les routeurs et contrôleurs UniFi Network.

## Fonctionnalités

- **Entonnoir de dimensionnement (v2) & Checklist auto-vérifiée :** calcule un plan cible (nombre d'AP, plan d'adressage VLAN/CIDR, matrice firewall inter-VLAN, stratégie SSID, notes radio) et contrôle automatiquement sa conformité contre le contrôleur.
- **Audit « Plan cible vs Réalité », vues AP & Clients :** score de santé (0–100), règles expertes filtrables avec chemin exact dans UniFi, cartes détaillées par AP (CPU/RAM/radios), recherche/filtrage clients par signal dBm et sélecteur multi-sites.
- **Télémétrie radio profonde & WebSocket temps réel (Classic API optionnelle) :** analyse les canaux (`1/6/11`), largeurs (`20/40/80 MHz`), puissances TX, occupation canal, clients faibles (`< -75 dBm`), interférences voisins, et écoute `wss://.../events` pour détecter **radars DFS**, **roaming ping-pong** et **boucles de déconnexion IoT**.
- **Apprentissage continu & Avant / Après :** historique SQLite WAL (30 jours), *baselines* **EWMA / Z-score** sur 7 jours, profil horaire, courbes SVG embarquées et détection automatique des changements de configuration avec calcul d'impact Avant / Après.
- **Sécurité réseau, lissage & règles ignorables (*snooze*) :** détecte UPnP actif, les redirections de ports sensibles et les objets IoT sur le VLAN principal ; lisse les pics ponctuels de *TX retries* sur 3 relevés et permet d'ignorer un constat assumé (temporairement ou définitivement).
- **Alerting proactif :** notifications **Discord**, **ntfy**, **Gotify** et **Webhook JSON** avec filtre de sévérité et *cooldown* anti-spam.
- **Durcissement HTTP & authentification :** en-têtes de sécurité (`CSP`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`) écran de connexion dédié (cookie `HttpOnly` / `SameSite=Strict`, anti brute-force 5 échecs / 15 min, anti-injection), rétrocompatibilité Basic Auth + Bearer token (`/metrics`) sélecteur thème sombre / clair et switch de langue **FR / EN / ES**.
- **Observabilité & Exports :** métriques **Prometheus** (`/metrics`, sans requête supplémentaire vers UniFi) et export complet de l'audit en **Markdown** ou **JSON**.

## Essayer en 10 secondes (Mode Démo sans routeur)

~~~bash
docker run --rm -p 127.0.0.1:8080:8080 -e UNIFI_MOCK=true ghcr.io/boris22100/compagnon:latest
~~~

Ouvre `http://127.0.0.1:8080` pour explorer les 2 sites de démonstration, la télémétrie radio, la checklist et les événements temps réel.

## Installation avec Docker Compose

### 1. Générer les accès lecture seule sur UniFi

- **API v1 (obligatoire) :** *Settings -> Control Plane -> Integrations -> Create API Key*.
- **Classic API + WebSocket (optionnel) :** crée un compte local dédié avec le rôle **View Only** dans *Admins & Users* et renseigne `UNIFI_CLASSIC_USER` / `UNIFI_CLASSIC_PASSWORD`.

### 2. Lancer le conteneur

~~~bash
git clone https://github.com/boris22100/compagnon.git
cd compagnon
cp .env.example .env
# Renseigner UNIFI_URL, UNIFI_API_KEY (et BIND_IP si accès sur le LAN)
docker compose pull
docker compose up -d
~~~

### Mettre à jour

~~~bash
cd compagnon
docker compose pull && docker compose up -d
~~~

## Variables d'environnement

| Variable | Défaut | Description |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | IP locale d'écoute exposée par Docker Compose |
| `PORT` | `8080` | Port HTTP exposé |
| `DB_PATH` | `/data/compagnon.db` | Chemin de la base SQLite (mode WAL) |
| `UNIFI_MOCK` | `false` | Active le mode démo simulé sans matériel UniFi |
| `UNIFI_URL` | *(vide)* | URL du contrôleur UniFi (ex. `https://192.168.1.1`) |
| `UNIFI_API_KEY` | *(vide)* | Clé d'API d'intégration UniFi (`X-API-KEY`) |
| `UNIFI_SITE_ID` | *(1er site)* | ID ou `internalReference` du site par défaut |
| `UNIFI_INSECURE_TLS` | `true` | Accepte le certificat auto-signé local du contrôleur |
| `UNIFI_CLASSIC_USER` | *(vide)* | Compte local UniFi *View Only* (radio profonde + WebSocket) |
| `UNIFI_CLASSIC_PASSWORD` | *(vide)* | Mot de passe du compte local *View Only* |
| `UNIFI_CLASSIC_SITE` | *(auto)* | Slug du site Classic API (ex. `default`) |
| `POLL_INTERVAL_SECS` | `300` | Intervalle de collecte périodique en secondes (min. `30`) |
| `ALERT_MIN_SEVERITY` | `warning` | Sévérité minimale des alertes (`info`, `warning`, `critical`) |
| `ALERT_COOLDOWN_SECS` | `1800` | Délai anti-spam entre deux alertes identiques (secondes) |
| `NOTIFY_DISCORD_URL` | *(vide)* | URL de webhook Discord |
| `NOTIFY_NTFY_URL` | *(vide)* | URL de topic ntfy (ex. `https://ntfy.sh/mon-topic`) |
| `NOTIFY_NTFY_TOKEN` | *(vide)* | Jeton Bearer optionnel pour ntfy |
| `NOTIFY_GOTIFY_URL` | *(vide)* | URL de base Gotify (ex. `https://gotify.example.tld`) |
| `NOTIFY_GOTIFY_TOKEN` | *(vide)* | Token d'application Gotify |
| `NOTIFY_WEBHOOK_URL` | *(vide)* | Webhook JSON générique (compatible Mattermost/Slack/Rocket.Chat via `text`, auto-détection Discord) |
| `NOTIFY_INSECURE_TLS` | `false` | Autorise un certificat auto-signé sur les webhooks locaux |
| `APP_AUTH_USER` | `admin` | Utilisateur HTTP Basic (actif si `APP_AUTH_PASSWORD` est défini) |
| `APP_AUTH_PASSWORD` | *(vide)* | Active l'authentification HTTP Basic sur l'UI et l'API (`/api/health` reste libre) |
| `METRICS_TOKEN` | *(vide)* | Jeton Bearer requis sur `GET /metrics` (`Authorization: Bearer <token>`) |
| `RUST_LOG` | `compagnon=info` | Niveau de logs (`info`, `debug`, `warn`) |

## Endpoints HTTP

| Méthode & Route | Rôle |
|---|---|
| `GET /` | Interface web Svelte 5 + TypeScript embarquée dans le binaire (`rust-embed`) |
| `GET /metrics` | Métriques Prometheus / OpenMetrics (lecture depuis SQLite + WS) |
| `GET /api/auth/status` | État de l'authentification et de la session courante |
| `POST /api/auth/login` | Ouverture de session (cookie `HttpOnly`, anti brute-force) |
| `POST /api/auth/logout` | Révocation de la session courante |
| `GET /api/health` | État du service, WebSocket, alertes et compteurs (toujours libre pour le `HEALTHCHECK`) |
| `GET /api/sites` | Liste des sites UniFi disponibles |
| `GET /api/unifi/test` | Test de connectivité lecture seule sur `/v1/sites` |
| `GET /api/unifi/snapshot` | Inventaire consolidé (`?site=...` optionnel) |
| `GET /api/audit` | Audit complet et checklist vérifiée (`?site=...` optionnel) |
| `GET /api/mutes` | Liste des constats ignorés actifs (`?site=...` optionnel) |
| `POST /api/mutes` | Ignore un constat (avec motif et durée optionnelle) |
| `DELETE /api/mutes/{finding_id}` | Réactive un constat ignoré |
| `GET /api/analytics` | Baselines EWMA/Z-score 7j, anomalies et Avant/Après (`?site=...`) |
| `GET /api/events` | Événements temps réel WebSocket et statut de connexion (`?site=...`) |
| `GET /api/export` | Téléchargement du rapport (`?format=md|json`, `?site=...`, `?lang=fr|en|es`) |
| `POST /api/notify/test` | Envoie une notification de test sur les canaux configurés |
| `GET /api/history` | 30 derniers snapshots SQLite (`?site=...`) |
| `POST /api/blueprint` | Calcul et persistance du plan cible v2 |
| `GET /api/blueprint/latest` | Dernier plan cible enregistré |

## Multi-architecture & vérification d'intégrité

L'image GHCR est publiée en multi-architecture (**`linux/amd64`** et **`linux/arm64`** pour Raspberry Pi / NAS ARM) avec SBOM SPDX et attestations SLSA signées :

~~~bash
gh attestation verify oci://ghcr.io/boris22100/compagnon:latest --owner boris22100
~~~

## Licence

Distribué sous licence [MIT](LICENSE).
