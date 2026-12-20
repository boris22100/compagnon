# Compagnon UniFi

[![CI](https://github.com/boris22100/compagnon/actions/workflows/ci.yml/badge.svg)](https://github.com/boris22100/compagnon/actions/workflows/ci.yml)
[![Security](https://github.com/boris22100/compagnon/actions/workflows/security.yml/badge.svg)](https://github.com/boris22100/compagnon/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/boris22100/compagnon)](https://github.com/boris22100/compagnon/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Service web auto-hébergé en **Rust** et **Docker** conçu comme compagnon **lecture seule** pour les routeurs et contrôleurs UniFi Network.

## Fonctionnalités

- **Entonnoir de dimensionnement (v2) & Checklist vérifiable :** calcule un plan cible (nombre d'AP selon surface, étages et cloisons, plan d'adressage VLAN/CIDR, matrice firewall inter-VLAN, stratégie SSID et notes radio) et vérifie automatiquement chaque point face à l'état réel de ton contrôleur.
- **Audit « Plan cible vs Réalité » :** score de santé (0–100) et règles expertes avec le chemin exact du réglage dans l'interface UniFi (équipements hors ligne, CPU/RAM, *TX retries*, surcharge SSID, Wi-Fi ouvert ou masqué, isolation invités, segmentation IoT, BSS Transition).
- **Télémétrie radio profonde (Classic API optionnelle) :** avec un compte local UniFi *View Only*, analyse les largeurs de bande (20/40/80 MHz), les canaux orthogonaux (`1/6/11`), les puissances TX en `Auto`, l'occupation canal, les clients faibles (`< -75 dBm`) et les interférences des AP voisins.
- **Apprentissage continu & Avant / Après :** collecte périodique dans SQLite (mode WAL, rétention 30 jours), calcul de *baselines* glissantes (**EWMA** + détection d'anomalies **Z-score** sur 7 jours), profil horaire de charge et marqueurs automatiques **Avant / Après** à chaque modification de configuration détectée.

## Architecture

- **Conteneur unique minimaliste :** binaire Rust (`axum`, `tokio`, `reqwest`/`rustls`, `rusqlite` embarqué) intégrant directement l'interface web et les graphiques SVG (zéro dépendance externe).
- **Durcissement par défaut :** exécution non-root (`uid 10001`), `cap_drop: [ALL]`, `no-new-privileges:true`, image `debian:bookworm-slim` vérifiée par Trivy avant publication sur GHCR.

## Installation rapide (Docker Compose)

### 1. Créer une clé API locale UniFi

Dans UniFi Network : **Settings -> Control Plane -> Integrations -> Create API Key**.

*(Optionnel)* Pour activer l'audit radio approfondi (canaux, largeur de bande, puissance TX, signal clients, AP voisins), crée un compte local dédié avec le rôle **View Only** dans **Admins & Users** et renseigne `UNIFI_CLASSIC_USER` / `UNIFI_CLASSIC_PASSWORD`.

### 2. Démarrer le service

~~~bash
git clone https://github.com/boris22100/compagnon.git
cd compagnon
cp .env.example .env
# Renseigner UNIFI_URL, UNIFI_API_KEY (et BIND_IP si accès sur le LAN)
docker compose pull
docker compose up -d
~~~

Interface web : `http://127.0.0.1:8080` (ou `http://<BIND_IP>:<PORT>` selon `.env`).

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
| `UNIFI_URL` | *(vide)* | URL du contrôleur UniFi (ex. `https://192.168.1.1`) |
| `UNIFI_API_KEY` | *(vide)* | Clé d'API d'intégration UniFi (`X-API-KEY`) |
| `UNIFI_SITE_ID` | *(1er site)* | ID ou `internalReference` du site cible (optionnel) |
| `UNIFI_INSECURE_TLS` | `true` | Accepte le certificat auto-signé local du contrôleur |
| `UNIFI_CLASSIC_USER` | *(vide)* | Utilisateur local UniFi *View Only* (télémétrie radio optionnelle) |
| `UNIFI_CLASSIC_PASSWORD` | *(vide)* | Mot de passe du compte local *View Only* |
| `UNIFI_CLASSIC_SITE` | *(auto)* | Slug du site Classic API (ex. `default`) |
| `POLL_INTERVAL_SECS` | `300` | Intervalle de collecte automatique en secondes (min. `30`) |
| `RUST_LOG` | `compagnon=info` | Niveau de logs (`info`, `debug`, `warn`) |

## Endpoints API

| Méthode & Route | Rôle |
|---|---|
| `GET /` | Tableau de bord web embarqué |
| `GET /api/health` | État du service, version, modules actifs et compteurs SQLite |
| `GET /api/unifi/test` | Test de connectivité lecture seule sur `/v1/sites` |
| `GET /api/unifi/snapshot` | Inventaire consolidé (v1 + télémétrie radio Classic) |
| `GET /api/audit` | Audit complet, checklist vérifiée et enregistrement d'un snapshot |
| `GET /api/analytics` | Baselines EWMA/Z-score 7j, anomalies, profil horaire et deltas Avant/Après |
| `GET /api/history` | 30 derniers snapshots d'audit enregistrés |
| `POST /api/blueprint` | Calcul et sauvegarde du plan cible v2 |
| `GET /api/blueprint/latest` | Dernier plan cible enregistré |

## Licence

Distribué sous licence [MIT](LICENSE).
