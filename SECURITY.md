# Politique de sécurité

## Versions supportées

| Version | Support sécurité | Note |
|---|---|---|
| `0.2.x` | Oui | Version courante recommandée |
| `0.1.x` | Non | Mettre à jour vers `>= 0.2.0` (correctif `RUSTSEC-2026-0459`) |

## Posture de sécurité du projet

- **Accès UniFi en lecture seule strict :** le client (`src/unifi.rs`) n'émet que des requêtes HTTP `GET` sur l'API locale d'intégration UniFi ; aucune écriture ni modification n'est effectuée sur le contrôleur.
- **Protection des secrets :** la clé `UNIFI_API_KEY` est injectée uniquement via variable d'environnement ou fichier `.env` local (exclu de Git), n'est jamais renvoyée par l'API HTTP ni écrite dans les logs, et le dépôt est contrôlé par Gitleaks.
- **Durcissement conteneur :** image `debian:bookworm-slim` mise à jour au build, exécution non-root (`uid 10001`), suppression complète des capabilities (`cap_drop: [ALL]`), `no-new-privileges:true`, liaison par défaut sur `127.0.0.1`.
- **Sécurité de la chaîne logicielle (*supply chain*) :**
  - Dépendances Rust verrouillées (`--locked`) et auditées quotidiennement via `cargo-audit` (RustSec).
  - Scan Trivy bloquant (vulnérabilités `CRITICAL`/`HIGH` corrigées, secrets, misconfigurations) exécuté **avant** toute publication d'image sur GHCR.
  - Épinglage par SHA de commit pour les actions sensibles (`trivy-action`) et suivi hebdomadaire Dependabot.
- **Recommandations de déploiement :**
  - Limiter l'accès au LAN ou placer le service derrière un reverse proxy avec authentification ; ne jamais exposer le port `8080` directement sur Internet.
  - Passer `UNIFI_INSECURE_TLS=false` dès que ton contrôleur UniFi dispose d'un certificat TLS reconnu.

## Signaler une vulnérabilité

Merci de **ne pas ouvrir d'issue publique** pour une faille de sécurité.

Utilisez l'onglet **Security -> Advisories -> Report a vulnerability** du dépôt GitHub (`boris22100/compagnon`) en précisant :
- La version ou le commit concerné.
- Les étapes de reproduction ou un PoC minimal.
- L'impact estimé.

Un accusé de réception est envoyé sous 72 heures ouvrées.
