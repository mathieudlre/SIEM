# siem-api : plan de contrôle

`siem-api` porte le **travail** des analystes : triage des alertes (statut, verdict, assignation), recherche bornée, vérification du journal d'audit. OpenSearch Dashboards reste l'outil d'**exploration**. Décisions de conception : [ADR-0004](adr/0004-postgresql-etat-metier.md) (PostgreSQL), [ADR-0005](adr/0005-service-siem-api.md) (siem-api), [ADR-0008](adr/0008-journal-audit-chaine.md) (journal d'audit).

- Interface et API : http://localhost:9104 (port lié à `127.0.0.1`).
- Contrat OpenAPI 3.1 : `GET /api/openapi.json` (source : `engine/crates/siem-api/openapi.json`). Un test vérifie que chaque opération décrite existe et exige une identité.

## 1. Architecture

```mermaid
flowchart LR
  E[siem-engine] -->|alerts.*| N[(NATS ALERTS)]
  N -->|consommateur durable siem-api| A[siem-api]
  A -->|état, audit<br/>réseau siem-control| P[(PostgreSQL)]
  A -->|lecture, recherche bornée,<br/>recopie du statut| O[(OpenSearch)]
  H[Analyste<br/>navigateur ou jeton] -->|:9104| A
```

- **PostgreSQL** est la source de vérité de l'état ; il est sur un réseau interne (`siem-control`), joignable par `siem-api` seulement, et non exposé sur le poste.
- **OpenSearch** reste la source des alertes (immuables) et des événements. Le statut de travail est **recopié au mieux** dans `siem.workflow.*` du document d'alerte, pour les dashboards. En cas d'écart, PostgreSQL fait foi. Un échec de recopie est compté (`siem_api_workflow_copy_errors_total`) et alerté (`SiemRecopieStatutEnEchec`).
- **Alimentation** : consommateur NATS durable `siem-api` sur le stream `ALERTS`. Au premier démarrage, il reprend les alertes encore présentes dans le stream (7 jours). L'insertion est idempotente : une alerte redistribuée ne change rien.

## 2. Authentification et rôles

Mêmes comptes que `siem-soar` (`secrets/siem-users.yml`, `siemctl user add`, voir [SOAR.md](SOAR.md)) : page de connexion et cookie de session, ou jeton personnel `Authorization: Bearer`. Toute requête POST de l'API exige l'en-tête `X-SIEM-Request` (anti-CSRF). Les sessions sont propres à chaque service : se connecter à `siem-api` ne connecte pas à la page du SOAR (DEBT-16).

| Route | viewer | analyst | responder | admin |
|---|---|---|---|---|
| `GET /api/whoami`, `GET /api/alerts`, `GET /api/alerts/{id}`, `GET /api/search` | ✅ | ✅ | ✅ | ✅ |
| `POST /api/alerts/{id}/transition`, `POST /api/alerts/{id}/assign` | ❌ 403 | ✅ | ✅ | ✅ |
| `GET /api/audit/verify` | ❌ | ❌ | ❌ | ✅ |

Chaque refus (403) est inscrit dans le journal d'audit (`authz.denied`).

## 3. Cycle de vie d'une alerte

```mermaid
stateDiagram-v2
  [*] --> new
  new --> acknowledged
  new --> in_progress
  new --> closed: verdict
  acknowledged --> in_progress
  acknowledged --> closed: verdict
  in_progress --> closed: verdict
  closed --> in_progress: réouverture
```

- **Verdict** obligatoire pour clore, refusé sinon : `true_positive`, `false_positive`, `benign` (activité réelle mais légitime : test autorisé, administration).
- **Concurrence** : chaque modification envoie la `version` lue. Si quelqu'un a modifié l'alerte entre-temps, la réponse est **409** et rien n'est changé (verrou de ligne + contrôle de version, testé avec deux requêtes simultanées).
- **Audit** : chaque transition et assignation est inscrite dans le journal **dans la même transaction** que le changement d'état. Il n'y a pas de changement sans trace, ni de trace sans changement.

Exemple (jeton personnel) :

```powershell
$h = @{ Authorization = "Bearer $env:SIEM_API_TOKEN"; 'X-SIEM-Request' = '1' }
Invoke-RestMethod -Method Post -Headers $h -ContentType 'application/json' `
  -Uri "http://localhost:9104/api/alerts/<id>/transition" -Body '{"to":"closed","verdict":"false_positive","version":1}'
```

## 4. Recherche bornée

`GET /api/search?q=...&target=events|alerts&from=...&to=...&size=...`

| Borne | Valeur |
|---|---|
| Résultats | 100 au plus (50 par défaut) |
| Fenêtre de temps | 7 jours au plus (24 h par défaut) |
| Requête | 512 caractères ; syntaxe `simple_query_string` limitée à ET, OU, NON, phrases et parenthèses : ni joker en tête, ni expression régulière, ni recherche floue |
| Côté OpenSearch | délai 5 s, `terminate_after` 100 000 documents |
| Index | `siem-events-*` ou `siem-alerts-*` seulement (pas `siem-audit`) |

## 5. Journal d'audit en base (ADR-0008, étape 2)

Table `audit_log` : même modèle et même chaînage SHA-256 que l'index `siem-audit` du SOAR ([SOAR.md](SOAR.md) §5). La colonne `doc` conserve le JSON exact sur lequel l'empreinte a été calculée.

- **Ajout seul garanti par la base** : un déclencheur refuse `UPDATE`, `DELETE` et `TRUNCATE`, quel que soit le compte ; le compte du service n'a que `SELECT` et `INSERT` sur la table.
- Ajouts sérialisés par un verrou consultatif (`pg_advisory_xact_lock`).
- `GET /api/audit/verify` (admin) recalcule la chaîne et donne la tête et la première rupture éventuelle.

Les décisions SOAR restent pour l'instant inscrites par `siem-soar` dans l'index `siem-audit` : elles passeront par `siem-api` au lot 6b.

## 6. Comptes et droits

| Composant | Compte | Droits |
|---|---|---|
| PostgreSQL | `siem_migrate` | Propriétaire du schéma ; utilisé seulement par le conteneur one-shot `siem-api-migrate` |
| PostgreSQL | `siem_api` | `SELECT`, `INSERT`, `UPDATE` sur `alert_state` ; `SELECT`, `INSERT` sur `audit_log` ; **aucun** droit de créer ou modifier des tables |
| OpenSearch | `siem-api` | Lecture de `siem-alerts-*` et `siem-events-*` ; écriture limitée aux index d'alertes, pour recopier le statut |
| NATS | `api` | Son consommateur durable sur `ALERTS` ; ne publie rien |

**Compromis assumé** : dans OpenSearch, `_update` exige aussi le droit d'écriture `index` (le document est réécrit). Un `siem-api` compromis pourrait donc modifier le contenu d'une alerte, sans pouvoir la supprimer ni écrire ailleurs (DEBT-19). Les alertes restent par ailleurs dans le stream NATS pendant 7 jours.

## 7. Migrations

Fichiers SQL versionnés dans `engine/crates/siem-api/migrations/`, embarqués dans le binaire et appliqués par `siem-api migrate` (service `siem-api-migrate`, au démarrage de la pile). Les comptes `siem_migrate` et `siem_api` sont créés une fois, à la création de la base, par `config/postgres/01-comptes.sh`.

## 8. Vérification

- Tests Rust (`cargo test -p siem-api`) : cycle de vie, bornes de recherche, contrat OpenAPI, CSP. Avec `SIEM_TEST_DATABASE_URL` : base éphémère par test, transitions et versions, **concurrence** (une réussite, un conflit), refus de `UPDATE`/`DELETE`/`TRUNCATE` sur le journal, parcours HTTP complet par rôle. En CI, job « api-db » avec un PostgreSQL de service.
- `./scripts/check_api.ps1` (lab) : alertes reçues depuis NATS, rôles, concurrence réelle, clôture avec verdict recopiée dans OpenSearch, chaîne intacte, droits du compte `siem_api` dans PostgreSQL, recherche bornée.
