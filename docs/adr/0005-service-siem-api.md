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

## Mise en œuvre (lot 6a, 2026-12-19)
- Binaire `siem-api` (axum) : triage des alertes, recherche bornée, vérification du journal d'audit, interface web (HTML et JavaScript servis comme fichiers, **CSP sans script en ligne**). Contrat `openapi.json` écrit à la main, vérifié par un test (chaque opération décrite existe et exige une identité).
- Authentification commune : le module `siem_auth::gate` (annuaire relu à chaud, sessions, verrouillage, identification par jeton ou cookie) est maintenant partagé par `siem-soar` et `siem-api`.
- **Lot découpé** : la bascule des décisions SOAR vers `siem-api`, l'API de `siem-soar` réservée à `siem-api` (mTLS) et le retrait de la page :9102 forment le **lot 6b**. En attendant, les deux interfaces coexistent, avec des sessions séparées.

## Mise en œuvre (lot 6b, 2026-12-20)
- `siem-api` est le **seul** point d'entrée des humains : il authentifie, vérifie le rôle (`responder`), journalise la demande puis relaie la décision vers l'API interne de `siem-soar`, avec le nom du compte.
- L'API de `siem-soar` (:9102) n'est plus servie qu'en HTTPS à TLS mutuel à l'identité `siem-api` (`siem_auth::serve::serve_mtls`, contrôle du `subjectAltName` après la poignée de main). Plus de page web, de sessions ni de fichier d'utilisateurs dans le SOAR ; port non publié. Vérifié sur le lab : depuis `attacker`, la connexion est refusée en HTTPS et rien ne répond en HTTP.
- Sens inverse : les faits de service du SOAR passent par l'écoute interne de `siem-api` (:9106, mTLS, identité `siem-soar`), qui impose l'acteur `siem-soar` et le domaine `soar.*`.
- `siemctl soar` vise `siem-api` (même chemin `/api/actions`, même jeton personnel) : la compatibilité annoncée est tenue.
