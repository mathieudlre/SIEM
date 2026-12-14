# Architecture Decision Records

Chaque décision structurante a son fichier : contexte, décision, alternatives, conséquences, critères de validation.

**Statuts :**
- **Accepté (rétro)** : décision déjà prise dans le code, documentée après coup.
- **Proposé** : décision recommandée, en attente de validation.
- **Accepté** : validé ; peut être implémenté.
- **Remplacé par ADR-XXXX** : obsolète.

| ADR | Titre | Statut |
|---|---|---|
| [0001](0001-ecs-schema-unique.md) | ECS comme schéma unique des événements | Accepté (rétro) |
| [0002](0002-conserver-la-pile-actuelle.md) | Conserver Vector, NATS JetStream, OpenSearch et le moteur Rust | Accepté (rétro) |
| [0003](0003-sigma-rsigma-detection-as-code.md) | Sigma via rsigma, detection-as-code imposé par les tests | Accepté (rétro) |
| [0004](0004-postgresql-etat-metier.md) | PostgreSQL pour l'état métier mutable (alertes, incidents) | Accepté (2026-12-14) |
| [0005](0005-service-siem-api.md) | Un service `siem-api`, seul point d'entrée des humains | Accepté (2026-12-14) |
| [0006](0006-authentification-rbac.md) | Comptes locaux Argon2id et rôles ; OIDC en option | Accepté (2026-12-14) |
| [0007](0007-mtls-interne.md) | mTLS interne avec la CA du lab | Accepté (2026-12-14) |
| [0008](0008-journal-audit-chaine.md) | Journal d'audit en ajout seul, chaîné par hachage | Accepté (2026-12-14) |
| [0009](0009-ia-assistante-locale.md) | IA : service séparé, local d'abord, lecture seule | Accepté (2026-12-14) |
| [0010](0010-ci-chaine-approvisionnement.md) | CI GitHub Actions et contrôle de la chaîne d'approvisionnement | Accepté (2026-12-14) |
| [0011](0011-deploiement-compose.md) | Docker Compose comme cible ; Kubernetes en démonstration | Accepté (2026-12-14) |
| [0012](0012-etat-correlation-nats-kv.md) | État de corrélation persistant dans NATS KV | Accepté (2026-12-14) |
