# ADR-0005 — Un service `siem-api`, seul point d'entrée des humains

- **Statut :** Accepté le 2026-12-14 (validation du plan de phase 2)
- **Date :** 2026-12-14

## Contexte
Aujourd'hui, les humains passent par OpenSearch Dashboards (lecture) et par la page :9102 de `siem-soar` (décisions). Il faut ajouter alertes, incidents, recherche bornée et assistant IA, sans multiplier les surfaces d'authentification.

## Décision
- Nouveau binaire **`siem-api`** (Rust, axum, dans le workspace) : authentification, RBAC, API REST documentée en **OpenAPI**, petite interface web de triage (HTML/JS sans framework, comme la page SOAR actuelle).
- `siem-api` lit OpenSearch avec un compte **en lecture seule** et écrit l'état dans PostgreSQL (ADR-0004).
- `siem-soar` devient un **exécuteur interne** : son API n'écoute plus que sur le réseau interne et n'accepte que `siem-api` (mTLS, ADR-0007). Les décisions (approuver, refuser, défaire) passent par `siem-api`, qui vérifie le rôle et transmet l'identité authentifiée.
- Une crate partagée **`siem-auth`** (vérification des mots de passe, jetons, rôles) porte toute l'authentification, pour ne pas l'écrire deux fois. Créée au lot 1 (comparaison de secrets, en-tête Basic), étendue au lot 4.

## Alternatives
| Option | Pourquoi pas |
|---|---|
| Étendre `siem-soar` avec les incidents | Mélange réponse (actions sur des machines) et gestion de cas ; agrandit la surface d'un service privilégié |
| Interface React / SPA complète | Coût élevé ; YAGNI tant que le modèle de données n'est pas stabilisé |
| Tout faire dans OpenSearch Dashboards (plugins) | Plugins Java/TypeScript liés aux versions d'OSD ; difficile à tester |

## Conséquences
- OpenSearch Dashboards reste l'outil d'**exploration** ; `siem-api` porte le **travail** (triage, incidents, décisions).
- La page :9102 actuelle est conservée jusqu'à la bascule, puis retirée (compatibilité de `siemctl` assurée par la même API).

## Validation
Contrat OpenAPI vérifié en CI ; tests d'autorisation par rôle sur chaque route ; `check_phase6.ps1` adapté et vert.
