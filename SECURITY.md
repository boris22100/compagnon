# Politique de sécurité

## Versions supportées

| Version | Support sécurité | Note |
|---|---|---|
| `0.6.x` | Oui | Version courante recommandée |
| `0.5.x` | Maintenance critique | Mettre à jour vers `0.6.x` |
| `<= 0.4.x` | Non | Mettre à jour vers `>= 0.6.2` |

## Posture de sécurité du projet

- **Accès UniFi en lecture seule strict :**
  - API d'intégration `v1` : requêtes HTTP `GET` exclusivement.
  - Classic API & WebSocket optionnels : seule l'ouverture de session (`/api/auth/login` ou `/api/login`) utilise `POST`, suivie exclusivement de requêtes `GET` (`/stat/device`, `/stat/sta`, `/stat/rogueap`, `/rest/setting`, `/rest/portforward`) et d'une écoute passive WebSocket (`wss://.../events`). L'usage d'un compte local dédié **View Only** est impératif.
- **Protection des secrets :** clés API, identifiants *View Only*, identifiants HTTP (`APP_AUTH_PASSWORD`, `METRICS_TOKEN`) et URLs/tokens de webhooks (`NOTIFY_*`) sont chargés uniquement depuis l'environnement (`.env` exclu de Git), conservés en mémoire vive, jamais exposés par l'API HTTP ni écrits dans les logs ou SQLite.
- **Vérification TLS sortante :** les notifications sortantes vérifient les certificats TLS par défaut (`NOTIFY_INSECURE_TLS=false`).
- **Durcissement HTTP & authentification :** en-têtes `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` sur l'API ; authentification optionnelle en temps constant par session cookie `HttpOnly` / `SameSite=Strict` (256 bits) avec protection anti brute-force (5 échecs / 15 min -> `HTTP 429`) et validation anti-injection, rétrocompatibilité Basic Auth sur l'API (`APP_AUTH_PASSWORD`) et Bearer sur `/metrics` (`METRICS_TOKEN`).
- **Durcissement conteneur :** image `debian:bookworm-slim` minimale (sans Node.js ni `curl`/`wget`, `HEALTHCHECK` assuré par le binaire Rust), utilisateur non-root (`uid 10001`), `cap_drop: [ALL]`, `no-new-privileges:true`, liaison par défaut sur `127.0.0.1`.
- **Chaîne logicielle :** dépendances verrouillées (`--locked`), `cargo-audit` quotidien (RustSec), Gitleaks, scan Trivy bloquant sur chaque architecture (`amd64` / `arm64`) avant publication GHCR, SBOM SPDX et attestations SLSA vérifiables via `gh attestation verify`, épinglage par SHA pour `trivy-action`, Dependabot hebdomadaire.
- **Recommandation de déploiement :** garder l'interface web et `/metrics` sur le LAN ou derrière un reverse proxy authentifié (et activer `APP_AUTH_PASSWORD` / `METRICS_TOKEN` en défense en profondeur) ; ne jamais exposer le port `8080` directement sur Internet.

## Signaler une vulnérabilité

Merci de **ne pas ouvrir d'issue publique** pour une faille de sécurité.

Utilisez l'onglet **Security -> Advisories -> Report a vulnerability** du dépôt GitHub (`boris22100/compagnon`) en précisant la version concernée, les étapes de reproduction et l'impact estimé. Un accusé de réception est envoyé sous 72 heures ouvrées.
