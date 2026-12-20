# Politique de sécurité

## Versions supportées

| Version | Support sécurité |
|---|---|
| `0.1.x` | Oui |

## Posture de sécurité du projet

- **Accès UniFi en lecture seule :** Compagnon ne requiert ni n'effectue aucune opération d'écriture sur les contrôleurs UniFi.
- **Durcissement conteneur :** image `debian:bookworm-slim`, exécution sans privilèges (`uid 10001`), suppression de toutes les capabilities Linux (`cap_drop: ALL`), `no-new-privileges:true`.
- **Contrôles automatisés :**
  - `cargo-audit` (base RustSec) sur les dépendances Rust.
  - Scan de secrets via Gitleaks et Trivy.
  - Scan de vulnérabilités et de misconfigurations conteneur/IaC via Trivy.
  - Mises à jour suivies via Dependabot.
- **Recommandation de déploiement :** garder l'exposition limitée au LAN ou derrière un reverse proxy authentifié ; ne jamais exposer directement le port `8080` sur Internet sans authentification.

## Signaler une vulnérabilité

Merci de **ne pas ouvrir d'issue publique** pour une faille de sécurité.

Utilisez l'onglet **Security -> Advisories -> Report a vulnerability** du dépôt GitHub (`boris22100/compagnon`) en précisant :
- La version ou le commit concerné.
- Les étapes de reproduction ou un PoC minimal.
- L'impact estimé.

Un accusé de réception est envoyé sous 72 heures ouvrées.
