# Compagnon UniFi

[![CI](https://github.com/boris22100/compagnon/actions/workflows/ci.yml/badge.svg)]([https://github.com/boris22100/compagnon/actions/workflows/ci.yml](https://github.com/boris22100/compagnon/actions/workflows/ci.yml))
[![Security](https://github.com/boris22100/compagnon/actions/workflows/security.yml/badge.svg)](https://github.com/boris22100/compagnon/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Service web auto-hébergé en **Rust** et **Docker** conçu comme compagnon **lecture seule** pour les routeurs et contrôleurs UniFi Network :

1. **Aide au dimensionnement initial :** entonnoir de questions (surface, cloisons, volume clients, IoT, invités) qui génère et enregistre un plan cible (nombre d'AP, segmentation VLAN, stratégie SSID, règles radio).
2. **Audit & optimisation continue :** interrogation en lecture seule des API locales UniFi pour comparer l'état réel au plan cible et guider les réglages radio/réseau sans jamais modifier la configuration du routeur.

## Principes techniques

- **Lecture seule stricte :** aucune écriture sur le contrôleur UniFi.
- **Monolithe léger en un seul conteneur :** binaire Rust (`axum` + `reqwest`/`rustls` + `rusqlite` embarqué en mode WAL), interface statique intégrée au binaire.
- **Sécurité par défaut :** conteneur non-root (`uid 10001`), `cap_drop: [ALL]`, `no-new-privileges:true`, liaison par défaut sur `127.0.0.1`.

## Démarrage rapide (Docker Compose)

~~~bash
git clone https://github.com/boris22100/compagnon.git
cd compagnon
cp .env.example .env
# Renseigner UNIFI_URL et UNIFI_API_KEY (optionnel pour tester l'entonnoir hors-ligne)
docker compose up -d --build
~~~

Interface web : `http://127.0.0.1:8080` (ou `http://<BIND_IP>:<PORT>` selon `.env`).

## Variables d'environnement

| Variable | Défaut | Description |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | IP locale d'écoute exposée par Docker Compose |
| `PORT` | `8080` | Port HTTP exposé |
| `DB_PATH` | `/data/compagnon.db` | Chemin de la base SQLite (mode WAL) |
| `UNIFI_URL` | *(vide)* | URL du contrôleur UniFi (ex. `https://192.168.1.1`) |
| `UNIFI_API_KEY` | *(vide)* | Clé d'API d'intégration UniFi (`X-API-KEY`) |
| `UNIFI_INSECURE_TLS` | `true` | Accepte le certificat auto-signé local du contrôleur |
| `RUST_LOG` | `compagnon=info` | Niveau de logs (`info`, `debug`, `warn`) |

## Endpoints API (v0.1)

- `GET /` — Interface web embarquée.
- `GET /api/health` — État du service, mode lecture seule, statut de configuration UniFi et nombre de plans enregistrés.
- `GET /api/unifi/test` — Test en lecture seule sur `/proxy/network/integration/v1/sites`.
- `POST /api/blueprint` — Calcul et persistance d'un plan cible de dimensionnement.

## Développement local

~~~bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
~~~

## Licence

Distribué sous licence [MIT](LICENSE).
