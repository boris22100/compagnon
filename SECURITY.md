# Politique de sécurité — Compagnon UniFi

## Versions supportées

| Version | Supportée | Statut |
|---|---|---|
| `0.7.x` | Oui | Version courante recommandée |
| `0.6.x` | Maintenance critique | Mettre à jour vers `0.7.x` |
| `<= 0.5.x` | Non | Mettre à jour vers `>= 0.7.2` |

## Architecture & garanties de sécurité

- **Lecture seule stricte côté UniFi :** l'application n'effectue aucune opération d'écriture sur le contrôleur UniFi (API officielle v1 en `GET`, Classic API *View Only* en `GET` sur `self/sites`, `stat/device`, `stat/sta`, `stat/rogueap`, `rest/setting`, `rest/portforward` et écoute WebSocket passive `wss://.../events`).
- **TLS UniFi strict par défaut (CWE-295) :** `UNIFI_INSECURE_TLS` vaut `false` par défaut pour les requêtes HTTPS et WebSocket WSS. Une autorité locale peut être fournie via `UNIFI_CA_CERT` (PEM). Un avertissement explicite est journalisé au démarrage si `UNIFI_INSECURE_TLS=true`.
- **Sessions & authentification :**
  - Sessions aléatoires 256 bits (`/dev/urandom`) stockées uniquement sous forme de **HMAC-SHA256** dans SQLite (`auth_sessions`) ; toute rotation de `APP_AUTH_PASSWORD` ou `APP_AUTH_USER` révoque immédiatement les sessions existantes (purge automatique au démarrage ; `PURGE_SESSIONS_ON_STARTUP=true` disponible).
  - Cookie `HttpOnly; SameSite=Strict` avec préfixe **`__Host-`** et attribut `Secure` en contexte HTTPS (ou via `COOKIE_SECURE=true`).
  - Comparaisons de secrets en temps constant et décodage Basic Auth reposant sur la crate auditée `base64`.
  - Protection dédiée de `/metrics` par jeton Bearer (`METRICS_TOKEN`).
- **Anti brute-force, anti-spoofing & rate limiting :**
  - Verrouillage de connexion (5 échecs / 15 min -> `HTTP 429`) et rate limiting API (`RATE_LIMIT_RPM`) indexés sur l'IP TCP *peer* ; les en-têtes `X-Forwarded-*` / `X-Real-IP` sont ignorés sauf si le *peer* correspond à `TRUSTED_PROXIES` (CWE-348).
  - Tables de lockout et de rate limiting strictement bornées en mémoire (`1000` entrées, éviction FIFO).
  - Cache court du snapshot UniFi (`SNAPSHOT_CACHE_SECS=15`) limitant l'amplification vers le contrôleur.
- **Durcissement HTTP & exposition minimale :**
  - En-têtes systématiques `Content-Security-Policy` (zéro CDN), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` sur l'API.
  - Vérification `Origin` / `Referer` sur les requêtes mutantes (`POST`/`PUT`/`PATCH`/`DELETE`).
  - `/api/health` réduit à `{"status":"ok"}` pour le `HEALTHCHECK` ; les métadonnées détaillées sont exposées sur `/api/status` (authentifié).
  - Liaison par défaut sur `127.0.0.1` hors Docker (`LISTEN_IP` / `BIND_IP`) et avertissement au démarrage si l'authentification est désactivée hors loopback ou si un webhook `NOTIFY_*_URL` utilise `http://`.
- **Durcissement conteneur & chaîne logicielle :**
  - Image finale `debian:bookworm-slim` épinglée par digest `@sha256:...` (sans `apt-get upgrade`, sans Node.js ni `curl`/`wget`), utilisateur non-root (`uid 10001`), `cap_drop: ALL`, `no-new-privileges: true`.
  - Dépendances verrouillées (`--locked`), `cargo-audit` quotidien (RustSec), Gitleaks sur historique complet, toutes les GitHub Actions épinglées par SHA, scan Trivy bloquant sur CVE corrigibles + visibilité des CVE *unfixed* sur `amd64` et `arm64`, SBOM SPDX et attestations SLSA vérifiables via `gh attestation verify`.

## Recommandations de déploiement

1. Activez `APP_AUTH_PASSWORD` (et `METRICS_TOKEN` si vous exposez `/metrics` à Prometheus).
2. Configurez `UNIFI_CA_CERT` avec le certificat de votre contrôleur UniFi plutôt que `UNIFI_INSECURE_TLS=true`.
3. Derrière un reverse proxy HTTPS (Traefik, Nginx, Pangolin…), définissez `TRUSTED_PROXIES` (IP/CIDR du proxy) et `COOKIE_SECURE=true`.
4. Ne commitez jamais `.env` ni la base SQLite (`data/compagnon.db`).

## Signaler une vulnérabilité

Merci de ne pas ouvrir d'issue publique pour une faille exploitable. Utilisez l'onglet **Security Advisories** du dépôt GitHub (`boris22100/compagnon`) en décrivant la version affectée et les étapes de reproduction.
