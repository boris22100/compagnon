# Politique de sécurité

## Versions supportées

| Version | Support sécurité | Note |
|---|---|---|
| `0.3.x` | Oui | Version courante recommandée |
| `0.2.x` | Maintenance critique | Mettre à jour vers `0.3.x` |
| `0.1.x` | Non | Mettre à jour vers `>= 0.2.0` (correctif `RUSTSEC-2026-0459`) |

## Posture de sécurité du projet

- **Accès UniFi en lecture seule strict :**
  - Sur l'API d'intégration `v1`, seules des requêtes HTTP `GET` sont émises.
  - Sur la Classic API optionnelle, seule la requête d'ouverture de session (`/api/auth/login` ou `/api/login`) utilise `POST`, suivie exclusivement de requêtes `GET` (`/stat/device`, `/stat/sta`, `/stat/rogueap`). L'utilisation d'un compte local dédié avec le rôle **View Only** est impérative.
- **Protection des secrets :** `UNIFI_API_KEY`, `UNIFI_CLASSIC_USER` et `UNIFI_CLASSIC_PASSWORD` sont lus uniquement depuis l'environnement (`.env` exclu de Git), conservés en mémoire vive uniquement, jamais renvoyés par les endpoints HTTP ni écrits dans les logs ou SQLite.
- **Durcissement conteneur :** image `debian:bookworm-slim` mise à jour au build, utilisateur non-root (`uid 10001`), `cap_drop: [ALL]`, `no-new-privileges:true`, exposition par défaut sur `127.0.0.1`.
- **Sécurité de la chaîne logicielle :** dépendances Rust verrouillées (`--locked`), audit quotidien `cargo-audit` (RustSec), scan Gitleaks, scan Trivy bloquant avant publication GHCR, épinglage par SHA pour `trivy-action`, suivi hebdomadaire Dependabot.
- **Recommandations de déploiement :** restreindre l'accès au LAN ou placer le conteneur derrière un reverse proxy authentifié ; activer `UNIFI_INSECURE_TLS=false` si le contrôleur dispose d'un certificat TLS de confiance.

## Signaler une vulnérabilité

Merci de **ne pas ouvrir d'issue publique** pour une faille de sécurité.

Utilisez l'onglet **Security -> Advisories -> Report a vulnerability** du dépôt GitHub (`boris22100/compagnon`) en précisant la version concernée, les étapes de reproduction et l'impact estimé. Un accusé de réception est envoyé sous 72 heures ouvrées.
