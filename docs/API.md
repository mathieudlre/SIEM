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
  A -->|décisions, mTLS :9102| S[siem-soar]
  S -->|faits de service, mTLS :9106| A
```

- **PostgreSQL** est la source de vérité de l'état ; il est sur un réseau interne (`siem-control`), joignable par `siem-api` seulement, et non exposé sur le poste.
- **OpenSearch** reste la source des alertes (immuables) et des événements. Le statut de travail est **recopié au mieux** dans `siem.workflow.*` du document d'alerte, pour les dashboards. En cas d'écart, PostgreSQL fait foi. Chaque recopie réussie est notée en base (`os_synced_version`) ; une tâche reprend chaque minute les recopies en échec. Le retard restant est publié (`siem_api_workflow_unsynced`) et alerté au-delà de 15 min (`SiemRecopieStatutEnEchec`).
- **Alimentation** : consommateur NATS durable `siem-api` sur le stream `ALERTS`. Au premier démarrage, il reprend les alertes encore présentes dans le stream (7 jours). L'insertion est idempotente : une alerte redistribuée ne change rien.

## 2. Authentification et rôles

Comptes nominatifs (`secrets/siem-users.yml`, `siemctl user add`, voir [SOAR.md](SOAR.md)) : page de connexion et cookie de session, ou jeton personnel `Authorization: Bearer`. Toute requête POST de l'API exige l'en-tête `X-SIEM-Request` (anti-CSRF). Depuis le lot 6b, `siem-api` est le **seul** service qui authentifie les analystes.

| Route | viewer | analyst | responder | admin |
|---|---|---|---|---|
| `GET /api/whoami`, `GET /api/alerts`, `GET /api/alerts/counts` (lot 14), `GET /api/alerts/{id}`, `GET /api/search` | ✅ | ✅ | ✅ | ✅ |
| `POST /api/alerts/{id}/transition`, `POST /api/alerts/{id}/assign` | ❌ 403 | ✅ | ✅ | ✅ |
| `POST /api/alerts/{id}/assist`, `POST /api/incidents/{id}/assist` (lot 12) | ❌ 403 | ✅ | ✅ | ✅ |
| `GET /api/ai/analyses?target=` (lot 12) | ✅ | ✅ | ✅ | ✅ |
| `GET /api/alerts/priority` (lot 12b) | ✅ | ✅ | ✅ | ✅ |
| `POST /api/search/assist` (lot 12b) | ❌ 403 | ✅ | ✅ | ✅ |
| `GET /api/assets`, `GET /api/reports/soc` (lot 13b) | ✅ | ✅ | ✅ | ✅ |
| `GET /api/actions`, `GET /api/actions/{id}` | ✅ | ✅ | ✅ | ✅ |
| `POST /api/actions/{id}/{approve, reject, rollback}` | ❌ 403 | ❌ 403 | ✅ | ✅ |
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
| Requête | 512 caractères ; syntaxe `simple_query_string` limitée à ET (`+`, et par défaut entre les mots), OU (`|`), NON (`-`), phrases et parenthèses ; pas de recherche par champ (`champ:valeur` est lu comme du texte : utiliser la recherche en langage naturel) : ni joker en tête, ni expression régulière, ni recherche floue |
| Côté OpenSearch | délai 5 s, `terminate_after` 100 000 documents |
| Index | `siem-events-*` ou `siem-alerts-*` seulement (pas `siem-audit`) |

## 5. Journal d'audit en base (ADR-0008, étape 2)

Table `audit_log` : même modèle et même chaînage SHA-256 que l'index `siem-audit` du SOAR ([SOAR.md](SOAR.md) §5). La colonne `doc` conserve le JSON exact sur lequel l'empreinte a été calculée.

- **Ajout seul garanti par la base** : un déclencheur refuse `UPDATE`, `DELETE` et `TRUNCATE`, quel que soit le compte ; le compte du service n'a que `SELECT` et `INSERT` sur la table.
- Ajouts sérialisés par un verrou consultatif (`pg_advisory_xact_lock`).
- `GET /api/audit/verify` (admin) recalcule la chaîne et donne la tête et la première rupture éventuelle.

Depuis le lot 6b, c'est le **seul** journal en service : décisions des analystes (demande, puis résultat) et faits de service du SOAR, reçus sur l'écoute interne. L'index `siem-audit` (lots 4 à 6a) est figé, toujours vérifiable par `siemctl audit verify`.

## 5 ter. Incidents (lot 7)

Routes `/api/incidents...` (lecture dès `viewer`, travail dès `analyst`) : liste, création, détail, transition, assignation, rattachement et détachement d'alertes, commentaires, tâches, preuves, rapport Markdown et indicateurs. Règles, regroupement automatique et chaîne de conservation : [INCIDENT_MANAGEMENT.md](INCIDENT_MANAGEMENT.md).

## 5 quater. Assistant SOC (lot 12)

`POST /api/alerts/{id}/assist` et `POST /api/incidents/{id}/assist` (dès `analyst`, quota `AI_MAX_PER_MINUTE` par compte, sinon 429) : `siem-api` construit le contexte avec ses outils en lecture seule, l'envoie à `siem-ai` par TLS mutuel, enregistre le résultat dans `ai_analysis` et l'inscrit au journal d'audit (`ai.analysis`). La réponse est **vérifiée** (`verified`), **rejetée** par les garde-fous (`rejected`, avec la raison) ou en **erreur** ; elle porte `generated_by_ai: true`. Aucun état ne change à la suite d'une analyse. Détails : [AI_ENGINE.md](AI_ENGINE.md) §8 à §12.

## 5 quinquies. Priorisation et recherche en langage naturel (lot 12b)

- `GET /api/alerts/priority?limit=` (dès `viewer`, 50 par défaut, 200 au plus) : alertes **ouvertes** classées par priorité. Priorité = risque (ou poids du niveau si l'alerte n'a pas de score) × (0,5 + précision passée de la règle), la précision étant lissée (Laplace) sur les verdicts des 90 derniers jours. Chaque alerte porte `priority`, `priority_explain` (phrase en français) et `rule_history`. **Simple ordre de lecture** : ni le statut, ni le niveau, ni la visibilité d'une alerte ne changent. Pas d'IA générative : calcul déterministe en SQL.
- `POST /api/search/assist` `{question}` (dès `analyst`, 300 caractères au plus, quota partagé avec l'assistant) : le modèle propose un **plan** (cible `events` ou `alerts`, 4 filtres au plus sur une liste de champs autorisés, mots-clés, fenêtre de 1 à 168 h). `siem-ai` le vérifie (valeurs libres présentes dans la question), `siem-api` le **revalide** puis construit et lance lui-même une recherche bornée (50 résultats, délai 5 s). La réponse contient le plan et les résultats ; la demande est tracée dans `ai_analysis` (`kind = search`, question et plan) et journalisée (`ai.search`). Détails : [AI_ENGINE.md](AI_ENGINE.md) §14 et §15.

## 5 sexies. Inventaire des actifs et rapport SOC (lot 13b)

- `GET /api/assets` (dès `viewer`) : inventaire lu au démarrage (`ASSETS_FILE`, `config/assets/assets.yml` ; erreur de syntaxe = refus de démarrer), facteur de chaque criticité et nombre d'alertes ouvertes par actif, plus celles d'hôtes non inventoriés. La file `GET /api/alerts/priority` porte désormais `asset` (nom, criticité, responsable) et une explication complétée. Voir [RISK_ENGINE.md](RISK_ENGINE.md) §3 bis.
- `GET /api/reports/soc?days=&sections=&format=` (dès `viewer`) : rapport périodique en JSON ou Markdown ; période de 1 à 90 jours, sections `alerts`, `incidents`, `soar`, `ai`, `assets` ; paramètre invalide = 400 ; génération journalisée (`report.generate`). Voir [INCIDENT_MANAGEMENT.md](INCIDENT_MANAGEMENT.md) §4 bis.

## 5 septies. Vue « En direct » (lot 15)

- `GET /api/live?minutes=` (dès `viewer`, 1 à 60 minutes, 15 par défaut) : instantané pour la vue En direct, interrogé toutes les 5 s. Histogramme de 30 intervalles (événements et alertes), 30 derniers événements et 30 dernières alertes avec des champs choisis (le document complet reste dans `GET /api/alerts/{id}`), messages tronqués à 200 caractères, 8 sources classées par alertes puis par événements, incidents ouverts dans la fenêtre. Fenêtre hors bornes = 400 ; OpenSearch indisponible = 502.
- Choix : une **interrogation bornée** plutôt qu'un flux poussé (SSE ou WebSocket) : aucune connexion longue à gérer, aucun droit NATS supplémentaire pour `siem-api`, et la charge est fixe (deux recherches et une requête par appel et par onglet ouvert). Pas d'audit par appel : une lecture toutes les 5 s noierait le journal.

## 5 bis. Actions de réponse (lot 6b)

`siem-api` relaie les décisions vers l'API interne de `siem-soar` (`https://siem-soar:9102/v1/actions...`), en TLS mutuel avec son certificat `siem-api`. Le SOAR refuse toute autre identité pendant la poignée de main.

1. Contrôles dans `siem-api` : en-tête anti-CSRF, rôle `responder`, identifiant d'action (UUID, caractères sûrs).
2. Demande inscrite au journal (`soar.<verbe>.request`) : si l'écriture échoue, **503** et rien n'est transmis.
3. Appel du SOAR avec le **nom du compte** (`{"actor": "<nom>"}`) : le SOAR applique le mode effectif, l'expiration et les quatre yeux (deux noms distincts pour une action sensible).
4. Résultat journalisé (`soar.<verbe>`, succès ou échec avec le message du SOAR) et relayé (200, 404 ou 409).

**Écoute interne** (`:9106`, TLS mutuel, identité `siem-soar` exigée) : `POST /internal/audit` reçoit les faits du SOAR (proposition, exécution automatique, expiration). `siem-api` impose l'acteur `siem-soar` (type service) et refuse tout autre domaine que `soar.*`, ainsi que tout champ `actor`.

## 6. Comptes et droits

| Composant | Compte | Droits |
|---|---|---|
| PostgreSQL | `siem_migrate` | Propriétaire du schéma ; utilisé seulement par le conteneur one-shot `siem-api-migrate` |
| PostgreSQL | `siem_api` | `SELECT`, `INSERT`, `UPDATE` sur `alert_state` ; `SELECT`, `INSERT` sur `audit_log` ; **aucun** droit de créer ou modifier des tables |
| OpenSearch | `siem-api` | Lecture de `siem-alerts-*` et `siem-events-*` ; écriture limitée aux index d'alertes, pour recopier le statut |
| NATS | `api` | Son consommateur durable sur `ALERTS` ; ne publie rien |
| TLS (lot 6b) | certificats `siem-api` | Client de l'API interne du SOAR ; serveur de l'écoute interne (client admis : `siem-soar`) |
| TLS (lot 12) | certificat client `siem-api` | Seul client admis par l'assistant de `siem-ai` (`AI_ALLOWED_CLIENT`) |
| PostgreSQL (lot 12) | `siem_api` | `SELECT`, `INSERT` sur `ai_analysis` (ajout seul, déclencheurs) |

**Compromis assumé** : dans OpenSearch, `_update` exige aussi le droit d'écriture `index` (le document est réécrit). Un `siem-api` compromis pourrait donc modifier le contenu d'une alerte, sans pouvoir la supprimer ni écrire ailleurs (DEBT-19). Les alertes restent par ailleurs dans le stream NATS pendant 7 jours.

## 7. Migrations

Fichiers SQL versionnés dans `engine/crates/siem-api/migrations/`, embarqués dans le binaire et appliqués par `siem-api migrate` (service `siem-api-migrate`, au démarrage de la pile). Les comptes `siem_migrate` et `siem_api` sont créés une fois, à la création de la base, par `config/postgres/01-comptes.sh`.

## 8. Vérification

- Tests Rust (`cargo test -p siem-api`) : cycle de vie, bornes de recherche, contrat OpenAPI, CSP. Avec `SIEM_TEST_DATABASE_URL` : base éphémère par test, transitions et versions, **concurrence** (une réussite, un conflit), refus de `UPDATE`/`DELETE`/`TRUNCATE` sur le journal, parcours HTTP complet par rôle. En CI, job « api-db » avec un PostgreSQL de service.
- `./scripts/check_api.ps1` (lab) : alertes reçues depuis NATS, rôles, concurrence réelle, clôture avec verdict recopiée dans OpenSearch, chaîne intacte, droits du compte `siem_api` dans PostgreSQL, recherche bornée.
