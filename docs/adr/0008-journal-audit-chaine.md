# ADR-0008 — Journal d'audit en ajout seul, chaîné par hachage

- **Statut :** Accepté le 2026-12-14 (validation du plan de phase 2)
- **Date :** 2026-12-14

## Contexte
Constat SEC-06 : le service SOAR peut réécrire son propre journal (`crud` sur `siem-soar-actions`). Les décisions humaines et celles de l'IA doivent être traçables et vérifiables.

## Décision
- Chaque fait d'audit (connexion, décision SOAR, changement de statut, analyse IA, modification de playbook) est un **nouvel enregistrement**, jamais une mise à jour.
- Champs : `seq`, `at`, `actor`, `actor_type` (`human` / `service` / `ai`), `action`, `object_type`, `object_id`, `details` (JSON), `prev_hash`, `hash = SHA-256(prev_hash || contenu canonique)`.
- **Étape 1 (lot 4, avant PostgreSQL)** : index OpenSearch `siem-audit` ; le rôle d'écriture n'a que `create_doc` (pas `index`, `update`, `delete`). L'index `siem-soar-actions` garde la vue « état courant ».
- **Étape 2 (lot 6)** : table `audit_log` dans PostgreSQL, droits `INSERT` + `SELECT` seulement, déclencheur qui refuse `UPDATE` et `DELETE`.
- `siemctl audit verify` recalcule la chaîne et signale la première rupture.
- Export quotidien du dernier hachage (ancre) vers un volume séparé, pour détecter une réécriture complète.

## Alternatives
- Signature par clé privée de chaque enregistrement : plus fort, gestion de clé en plus ; possible plus tard.
- Stockage WORM externe (S3 Object Lock) : hors périmètre d'un lab local.

## Validation
Test : modifier un enregistrement à la main → `audit verify` signale la rupture ; le compte de service ne peut pas supprimer (403 / erreur SQL).
