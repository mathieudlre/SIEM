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

## Mise en œuvre (lot 4, 2026-12-17)
- Crate `siem-audit` : modèle, chaînage, vérification indépendante du stockage (sur les documents relus), écriture dans OpenSearch par `_create` (numéro déjà pris → 409, relecture de la tête, nouvel essai).
- **Écart constaté** : OpenSearch n'a **pas** de groupe d'actions `create_doc`, et `indices:data/write/index` autorise aussi l'écrasement d'un document. Le compte `siem-soar` reçoit `indices:data/write/index`, `indices:data/write/bulk*` (nécessaire à `_create`) et `read` : ni suppression ni `_update`, y compris par `_bulk` (droits vérifiés élément par élément). Un écrasement complet reste possible, mais il est **détecté** par la vérification, pas empêché. L'interdiction stricte relève de l'étape 2 (PostgreSQL, lot 6).
- **Ancre** : pas d'export quotidien vers un volume séparé dans ce lot. La tête de chaîne est écrite dans le journal du conteneur `siem-soar` à chaque ajout, et `siemctl audit verify --expect-head` compare la tête à une valeur notée ailleurs (DEBT-15).
- Une décision humaine n'est exécutée que si sa **demande** a été journalisée (sinon 503) ; l'alerte Prometheus `SiemJournalAuditEnEchec` signale les échecs d'écriture.
- **Validation constatée** : tests unitaires (modification, suppression, insertion, empreinte recalculée) ; sur le lab, falsification d'une **copie** du journal détectée (« RUPTURE au numéro 1 ») ; `siem-soar` reçoit 403 en suppression, en `_update` et en suppression par `_bulk`.

## Étape 2 (lot 6a, 2026-12-19)
- Table `audit_log` dans PostgreSQL : un déclencheur refuse `UPDATE`, `DELETE` et `TRUNCATE` pour tout compte ; `siem_api` n'a que `SELECT` et `INSERT` (vérifié sur le lab). L'interdiction de réécrire, impossible dans OpenSearch (DEBT-15), est donc garantie par la base pour ce qu'écrit `siem-api`.
- Chaque changement d'état et son enregistrement d'audit sont écrits dans la **même transaction**.
- Les décisions SOAR restent dans l'index `siem-audit` jusqu'au lot 6b. Il y a donc deux chaînes, chacune vérifiable : `siemctl audit verify` pour OpenSearch, `GET /api/audit/verify` pour PostgreSQL.

## Journal unique en base (lot 6b, 2026-12-20)
- Les décisions SOAR sont journalisées par `siem-api` (demande avant d'agir, puis résultat) et les faits de service du SOAR arrivent par l'écoute interne mTLS de `siem-api`. Il n'y a plus qu'**une** chaîne en service, dans `audit_log`.
- Le compte OpenSearch `siem-soar` perd tout droit d'écriture sur `siem-audit` : l'index (lots 4 à 6a) est figé et reste vérifiable par `siemctl audit verify`. L'écrasement possible signalé au lot 4 (DEBT-15) n'existe donc plus pour aucun compte de service.
- Reste ouvert : l'ancre de la tête de chaîne hors de la base. La sauvegarde quotidienne (`pg_dump`) en conserve une copie datée, sur le même disque.
