# Compagnon UniFi

[![CI](https://github.com/boris22100/compagnon/actions/workflows/ci.yml/badge.svg)](https://github.com/boris22100/compagnon/actions/workflows/ci.yml)
[![Security](https://github.com/boris22100/compagnon/actions/workflows/security.yml/badge.svg)](https://github.com/boris22100/compagnon/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/boris22100/compagnon)](https://github.com/boris22100/compagnon/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Service web auto-hébergé en **Rust** et **Docker** conçu comme compagnon **lecture seule** pour les routeurs et contrôleurs UniFi Network :

1. **Dimensionnement initial (Plan cible) :** entonnoir de questions (surface, cloisons, volume clients, IoT, invités) qui calcule et persiste un plan cible (nombre d'AP, segmentation VLAN, stratégie SSID, règles radio).
2. **Audit « Plan cible vs Réalité » :** interrogation en lecture seule de l'API locale d'intégration UniFi (`v1`) avec calcul d'un score de santé (0–100), détection d'anomalies (équipements hors ligne, CPU/RAM, *TX retries*, surcharge SSID, Wi-Fi ouvert ou masqué, isolation invités, segmentation IoT, BSS Transition) et chemin exact du réglage dans UniFi.
3. **Collecte continue & historique :** tâche de fond périodique enregistrant les snapshots dans SQLite (mode WAL) avec rétention glissante sur 30 jours et bouton **« Ré-auditer (Vérifier mes changements) »**.

## Architecture

- **Backend Rust (`axum`, `tokio`, `reqwest`/`rustls`, `rusqlite` WAL) :**
  - `src/main.rs` — Serveur HTTP, endpoints API et tâche de collecte périodique.
  - `src/unifi.rs` — Client lecture seule sur `/proxy/network/integration/v1/*`.
  - `src/blueprint.rs` — Calcul du plan cible de dimensionnement.
  - `src/audit.rs` — Moteur de règles expertes et scoring de santé.
  - `src/db.rs` — Persistance SQLite WAL (plans cibles et historique 30 jours).
- **Frontend embarqué (`static/index.html`) :** compilé directement dans le binaire (aucune dépendance Node/JS externe).
- **Conteneur durci :** image multi-stage `debian:bookworm-slim`, non-root (`uid 10001`), `cap_drop: [ALL]`, `no-new-privileges:true`, publiée sur GHCR uniquement après validation Trivy.

## Déploiement rapide (GHCR)

### 1. Générer une clé API UniFi

Dans UniFi Network : **Settings -> Control Plane -> Integrations -> Create API Key** (clé locale utilisée exclusivement en lecture `GET`).

### 2. Lancer avec Docker Compose

~~~bash
git clone https://github.com/boris22100/compagnon.git
cd compagnon
cp .env.example .env
# Renseigner UNIFI_URL, UNIFI_API_KEY et BIND_IP si besoin
docker compose pull
docker compose up -d
~~~

Interface web : `http://127.0.0.1:8080` (ou `http://<BIND_IP>:<PORT>` selon `.env`).

### Mise à jour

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
| `POLL_INTERVAL_SECS` | `300` | Intervalle de collecte automatique en secondes (min. `30`) |
| `RUST_LOG` | `compagnon=info` | Niveau de logs (`info`, `debug`, `warn`) |

## Endpoints API

| Méthode & Route | Rôle |
|---|---|
| `GET /` | Tableau de bord web embarqué |
| `GET /api/health` | État du service, version, configuration UniFi et compteurs SQLite |
| `GET /api/unifi/test` | Test de connectivité lecture seule sur `/v1/sites` |
| `GET /api/unifi/snapshot` | Inventaire brut consolidé (équipements, réseaux, SSID, clients) |
| `GET /api/audit` | Audit en direct « Plan cible vs Réalité » + enregistrement d'un snapshot |
| `GET /api/history` | 30 derniers snapshots d'audit enregistrés |
| `POST /api/blueprint` | Calcul et sauvegarde d'un plan cible de dimensionnement |
| `GET /api/blueprint/latest` | Dernier plan cible enregistré |

## Développement & Procédure de release

### Vérifications locales

~~~bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
~~~

### Publier une nouvelle version

1. Mettre à jour `version` dans `Cargo.toml`, alimenter `CHANGELOG.md` et vérifier `README.md` / `SECURITY.md`.
2. Committer sur `main` puis poser un tag SemVer :

~~~bash
git tag v0.x.y
git push origin main
git push origin v0.x.y
~~~

Le workflow CI exécute `fmt`/`clippy`/`test`, scanne l'image Docker avec Trivy, publie `ghcr.io/boris22100/compagnon:v0.x.y` et `:latest`, puis crée automatiquement la GitHub Release en tant que **Latest** à partir du `CHANGELOG.md`.

## Licence

Distribué sous licence [MIT](LICENSE).
