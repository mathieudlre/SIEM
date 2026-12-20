# ADR-0004 — PostgreSQL pour l'état métier mutable

- **Statut :** Accepté le 2026-12-14 (validation du plan de phase 2)
- **Date :** 2026-12-14

## Contexte
Le cycle de vie des alertes (statut, assignation, verdict, commentaires) et la gestion des incidents (regroupement, timeline, preuves, tâches) demandent des **données mutables**, des **relations** (un incident regroupe N alertes) et des **transitions concurrentes sûres** (deux analystes sur la même alerte). Aujourd'hui, seuls les événements et les alertes **immuables** existent, dans OpenSearch.

## Décision
Ajouter **PostgreSQL** comme **plan de contrôle** :
- tables : `alert_state`, `incident`, `incident_alert`, `comment`, `evidence`, `task`, `audit_log`, `ai_analysis` (voir le modèle dans [ARCHITECTURE.md](../ARCHITECTURE.md#8-modèle-de-données)) ;
- OpenSearch reste la **source des événements et des alertes** (recherche, agrégations, rétention) ;
- PostgreSQL est la **source de vérité de l'état** ; `siem-api` recopie le statut courant dans le champ `siem.workflow.*` du document d'alerte OpenSearch, **au mieux** (pour les dashboards). En cas d'écart, PostgreSQL fait foi et une commande de resynchronisation existe ;
- accès par `sqlx` (Rust, MIT/Apache-2.0), **migrations versionnées** dans le dépôt ;
- un compte PostgreSQL par service, sans droit DDL hors migrations ;
- sauvegarde par `pg_dump` planifié, testée par une restauration (lot 6 de la roadmap, qui étend les sauvegardes du lot 2).

## Alternatives
| Option | Pour | Contre |
|---|---|---|
| **(A) Index OpenSearch dédiés** (contrôle de concurrence `if_seq_no`) | Aucune brique de plus | Pas de transaction multi-documents, pas de contrainte d'intégrité, jointures absentes, historique d'audit délicat |
| **(B) PostgreSQL** — *recommandé* | Transactions, contraintes, migrations, modèle relationnel naturel pour les incidents | Une brique de plus (≈ 128 à 256 Mo de mémoire à prévoir, **à mesurer**), sauvegarde séparée |
| (C) SQLite embarqué dans `siem-api` | Très simple | Un seul écrivain, pas de HA, mal adapté à plusieurs services |

## Conséquences
- Nouveau service Compose `postgres` sur un réseau `siem-control` interne, volume dédié, non exposé hors `127.0.0.1`.
- Les identifiants d'alerte (UUID v5 existants) deviennent les clés de jointure entre OpenSearch et PostgreSQL.
- Les comptes analystes **ne sont pas** stockés en base (voir ADR-0006) : la base ne contient que des noms d'utilisateur.

## Validation
- Tests d'intégration `sqlx` sur une base éphémère en CI.
- Test de concurrence : deux transitions simultanées sur la même alerte → une seule réussit.
- Restauration d'un `pg_dump` dans une base vide, comparaison des comptes.

## Mise en œuvre (lot 6a, 2026-12-19)
- Service `postgres` (17, image épinglée), réseau interne `siem-control`, volume `pg-data`, **non exposé** sur le poste ; ~42 Mo mesurés pour ~500 alertes.
- Tables de ce lot : `alert_state` et `audit_log`. Les tables d'incidents (`incident`, `incident_alert`, `comment`, `evidence`, `task`) et `ai_analysis` viendront avec les lots 7 et 12 (YAGNI).
- Comptes : `siem_migrate` (propriétaire, migrations seulement, conteneur one-shot `siem-api-migrate`) et `siem_api` (DML limité, **aucun droit DDL**), créés par `config/postgres/01-comptes.sh` à la création de la base.
- Requêtes écrites à la main avec `sqlx` 0.9, **constantes** (composées avec `concat!`) : aucune requête SQL n'est construite à l'exécution ; migrations embarquées (`sqlx::migrate!`).
- Concurrence : `SELECT … FOR UPDATE` + contrôle de version : une seule de deux transitions simultanées réussit (testé en base et sur le lab).
- **Écarts** : connexion à PostgreSQL **sans TLS** sur le réseau interne (DEBT-18) ; `pg_dump` dans les sauvegardes et resynchronisation OpenSearch : lot 6b.
