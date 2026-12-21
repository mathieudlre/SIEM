# Gestion des incidents (lot 7)

Un **incident** regroupe des alertes qui décrivent une même attaque, et porte le travail de l'équipe : statut, assignation, commentaires, tâches, preuves, actions de réponse liées et rapport final. Il vit dans PostgreSQL, à côté de l'état des alertes ; les alertes elles-mêmes restent dans OpenSearch ([ADR-0004](adr/0004-postgresql-etat-metier.md)).

- Interface : http://localhost:9104, section **Incidents**.
- API : `/api/incidents...`, décrite dans le contrat OpenAPI (`GET /api/openapi.json`) et dans [API.md](API.md).
- Vérification de bout en bout : `./scripts/check_incidents.ps1`.

## 1. Cycle de vie

```mermaid
stateDiagram-v2
  [*] --> open: création manuelle ou regroupement automatique
  open --> triage: prise en charge
  triage --> investigating: confirmé
  triage --> closed: faux positif (motif)
  investigating --> containment: action de réponse proposée
  containment --> investigating: action refusée ou défaite
  containment --> eradication: actions exécutées et vérifiées
  eradication --> recovery
  recovery --> post_incident: rapport et leçons
  post_incident --> closed: motif
```

- Toute autre transition est refusée (**422**), avec la liste des statuts possibles.
- **Clore exige un motif** (`reason`), conservé dans `resolution` et repris dans le rapport.
- **Concurrence** : chaque transition et chaque assignation envoie la `version` lue ; si quelqu'un a modifié l'incident entre-temps, la réponse est **409**.
- **Incident clos** : plus de rattachement ni de détachement d'alerte, plus de nouvelle tâche.
- Horodatages : `opened_at`, `triaged_at` (première sortie de `open`), `closed_at`.

## 2. Regroupement automatique

À chaque alerte reçue (consommateur NATS de `siem-api`), les règles de `config/incidents/grouping.yml` sont lues dans l'ordre ; la **première** qui s'applique donne une clé `règle:entité`.

| Champ | Rôle |
|---|---|
| `min_level` | Niveau minimal pour **ouvrir** un incident |
| `include_min_level` | Niveau minimal pour **rejoindre** un incident ouvert (alertes de contexte) ; par défaut `min_level` |
| `key` | Entité commune : `source_ip`, `host_name` ou `rule_id` |
| `window_minutes` | L'alerte rejoint l'incident si sa dernière alerte date de moins de N minutes |

Règles livrées :

| Règle | Ouvre dès | Rejoint dès | Entité | Fenêtre |
|---|---|---|---|---|
| `same-source-ip` | high | medium | IP source | 60 min |
| `same-host` | high | high | hôte | 60 min |

- Une alerte qui peut ouvrir un incident rejoint celui de même clé s'il est ouvert et récent, sinon elle en crée un. À la création, les **alertes de contexte** de la même entité déjà reçues dans la fenêtre sont reprises.
- Une alerte de contexte sans incident ouvert reste dans la file de triage : elle n'ouvre rien.
- Une alerte appartient à **un** incident au plus. Le regroupement est idempotent (une alerte redistribuée par NATS ne change rien) et sérialisé par clé (verrou consultatif) : deux alertes simultanées ne créent pas deux incidents.
- Sévérité de l'incident : celle de l'alerte la plus grave rattachée.
- Les règles sont relues au démarrage de `siem-api` (`docker compose restart siem-api`). Fichier absent : pas de regroupement, avertissement dans les journaux.

Exemple constaté sur le lab (`check_incidents.ps1`) : un bruteforce SSH avec hydra produit des alertes `low` (échecs isolés), `medium` (bruteforce) et `high` (connexion réussie après bruteforce). L'incident « Connexion réussie après un bruteforce — 172.19.0.2 » regroupe l'alerte `high` et les alertes `medium` reprises comme contexte (3 alertes lors de la vérification) ; les échecs isolés restent en file de triage.

## 3. Travail sur un incident

| Élément | Règles |
|---|---|
| Commentaire | 4000 caractères, timeline en **ajout seul** |
| Tâche | Titre de 200 caractères, assignation facultative à un compte existant ; `todo` → `done` (qui, quand) |
| Preuve « fichier » | 1 Mio au plus, envoyée en base64 ; SHA-256 **calculé par siem-api** |
| Preuve « événement » | Document de `siem-events-*` (7 derniers jours) : son JSON est figé dans la preuve et haché, et son emplacement (`index/_doc/id`) est noté |
| Actions de réponse | Les actions du SOAR dont l'alerte est rattachée à l'incident sont affichées dans son détail et dans le rapport |

- **Chaîne de conservation** : les preuves et la timeline sont en ajout seul. Un déclencheur refuse `UPDATE`, `DELETE` et `TRUNCATE` quel que soit le compte, et le compte du service n'a que `SELECT` et `INSERT`.
- **Téléchargement** : toujours en pièce jointe (`Content-Disposition: attachment`, `application/octet-stream`), nom de fichier réduit à des caractères sûrs, empreinte dans l'en-tête `X-Evidence-SHA256`. Un fichier déposé n'est jamais interprété par le navigateur.
- Chaque opération est inscrite dans le **journal d'audit** (`incident.create`, `incident.transition`, `incident.assign`, `incident.alert_attach`, `incident.alert_detach`, `incident.comment`, `incident.task_add`, `incident.task_done`, `incident.evidence_add`) dans la même transaction que le changement.

## 4. Rapport

`GET /api/incidents/{id}/report` renvoie un rapport **Markdown** en pièce jointe : synthèse, description, résolution, alertes, actions de réponse, tâches, preuves (avec empreintes) et chronologie.

Les champs venus des journaux (noms de règles, hôtes, messages) et des analystes sont rendus **inertes** : sur une ligne, caractères de mise en forme Markdown et HTML échappés. Un titre comme `a](http://evil)<img ...>` reste du texte.

## 4 bis. Rapport SOC périodique (lot 13b)

`GET /api/reports/soc?days=7&sections=alerts,incidents,soar,ai,assets&format=markdown` (dès `viewer`) : bilan d'une période de 1 à 90 jours, sections au choix, en JSON ou en Markdown (fichier joint `rapport-soc-AAAAMMJJ.md`) : alertes par niveau, statut et verdict, règles les plus actives avec leurs vrais et faux positifs, incidents (ouverts, clos, MTTA, MTTR), décisions SOAR journalisées, usage de l'assistant IA (demandes, latence, jetons), alertes ouvertes par criticité d'actif. Agrégats lus dans PostgreSQL seulement, sans log brut ; texte neutralisé ; chaque génération est journalisée (`report.generate`). Un lien « Rapport SOC (7 jours) » est dans l'interface de triage.

## 5. Indicateurs

`GET /api/incidents/metrics?days=30` :

| Indicateur | Définition |
|---|---|
| `opened`, `closed`, `active` | Incidents ouverts dans la période, dont clos et encore actifs |
| `mtta_seconds` | Moyenne de `triaged_at - opened_at` (délai de prise en charge) |
| `mttr_seconds` | Moyenne de `closed_at - opened_at` (délai de résolution) |
| `by_severity` | Répartition par sévérité |

Ces moyennes portent sur les incidents réellement traités dans la base. Les valeurs obtenues dans le lab par les scripts de vérification ne sont pas représentatives d'une équipe SOC.

## 6. Droits

| Opération | viewer | analyst | responder | admin |
|---|---|---|---|---|
| Lire la liste, le détail, le rapport, les preuves, les indicateurs | ✅ | ✅ | ✅ | ✅ |
| Créer, faire avancer, assigner, rattacher, commenter, ajouter tâches et preuves | ❌ 403 | ✅ | ✅ | ✅ |

Compte PostgreSQL `siem_api` : `SELECT`, `INSERT`, `UPDATE` sur `incident` et `incident_task` ; `SELECT`, `INSERT`, `DELETE` sur `incident_alert` (détachement tracé) ; `SELECT`, `INSERT` sur `incident_event` et `evidence`.

## 7. Limites

- Le contenu des preuves est stocké dans PostgreSQL (1 Mio par fichier) : adapté au lab, pas à des captures réseau volumineuses (DEBT-21).
- Les actions SOAR sont reliées à l'incident par leurs alertes, pas par un lien direct : une action lancée hors alerte n'apparaît pas.
- Le regroupement ne s'applique qu'aux alertes reçues **après** le démarrage du lot 7 ; les alertes antérieures peuvent être rattachées à la main.
