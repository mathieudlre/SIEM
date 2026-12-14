# Politique de sécurité

## Nature du projet

Ce dépôt est un **SIEM de laboratoire**, destiné à l'apprentissage et à la démonstration. Il n'est pas prévu pour superviser un environnement de production sans les adaptations listées dans [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) (§5, risques acceptés).

Le lab contient **volontairement** des éléments faibles : un conteneur attaquant, une victime avec un compte `sudo` sans mot de passe, des outils offensifs (`nmap`, `hydra`). Ils ne sont joignables que sur le réseau Docker `siem-lab`, sans accès à Internet. Ce ne sont pas des vulnérabilités à signaler.

## Signaler une vulnérabilité

- **Ne pas ouvrir d'issue publique.**
- Utiliser le signalement privé de GitHub : onglet *Security* du dépôt, puis *Report a vulnerability*.
- Indiquer : composant et version (commit), scénario reproductible **dans le lab**, impact, et si possible une correction.
- Délai d'accusé de réception visé : 7 jours. Projet personnel : pas d'engagement de correction sous un délai garanti.

## Versions prises en charge

Seule la branche `main` reçoit des correctifs.

## Ce qui est dans le périmètre

- Contournement de l'authentification ou des rôles (API SOAR, futur `siem-api`).
- Exécution de commandes ou action de réponse sur une cible non autorisée via `siem-soar` ou `lab-agent`.
- Injection (XSS, injection de commande, injection de prompt une fois l'IA ajoutée) à partir du **contenu d'un log**.
- Fuite de secrets (dépôt, images, journaux).
- Altération ou suppression de journaux par un compte de service.
- Dépendance ou image vulnérable non détectée par la CI.

## Pratiques en place

| Domaine | Mesure | Où |
|---|---|---|
| Secrets | Jamais dans Git (`.env` ignoré), montés en fichiers `/run/secrets`, générés par `scripts/init_env.ps1` ; gitleaks en CI sur tout l'historique | `.gitignore`, `docker-compose.yml`, CI |
| Transport | CA du lab, TLS vérifié vers OpenSearch ; mTLS interne prévu (ADR-0007) | `config/init/certs.sh` |
| Moindre privilège | Un compte OpenSearch et un compte NATS par service ; conteneurs non root, `cap_drop: ALL` | `config/init/init.sh`, `config/nats/nats-server.conf` |
| Réponse | `SOAR_MAX_MODE=dry-run` par défaut, validation humaine, cibles validées deux fois, commandes sans shell | `siem-soar`, `lab-agent` |
| Entrées hostiles | Échappement des notifications, `textContent` dans les pages, validation des cibles | `siem-notify`, `siem-soar` |
| Chaîne d'approvisionnement | `Cargo.lock` versionné, cargo-deny (RustSec, licences, provenance), Trivy sur les images, actions épinglées par SHA, Dependabot | `engine/deny.toml`, `.github/` |

Les faiblesses **connues** et leur traitement sont suivis dans [docs/AUDIT.md](docs/AUDIT.md) et [docs/ROADMAP.md](docs/ROADMAP.md).

## Tests de sécurité

Uniquement contre le lab local : réseau `siem-lab`, conteneurs portant le label `siem.lab=true`. Ne jamais pointer les outils du lab, ni les actions SOAR, vers une machine extérieure.
