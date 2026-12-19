# Schéma des données

Les événements sont normalisés en **ECS 8.17** ([ADR-0001](adr/0001-ecs-schema-unique.md)) par Vector (`collectors/vector/conf.d/`), puis indexés dans OpenSearch et publiés sur NATS. Ce document décrit les champs communs, l'identité d'un événement et le traitement des événements invalides (lot 5).

## 1. Chemin d'un événement

```mermaid
flowchart LR
  S[Source<br/>syslog, fichier, rejeu HTTP] --> P[Normalisation par source<br/>*_parse : ECS + brut capturé]
  P --> F[event_finalize<br/>ecs.version, event.ingested,<br/>event.original borné, event.hash]
  F --> O[opensearch_id<br/>copie de l'empreinte]
  O --> OS[(OpenSearch<br/>siem-events-module-date<br/>_id = event.hash)]
  F --> N[(NATS EVENTS<br/>events.module<br/>Nats-Msg-Id = event.hash)]
  N --> E{Moteur :<br/>validation}
  E -->|valide| D[Détection, corrélation]
  E -->|invalide| Q[(NATS DLQ<br/>dlq.events)]
```

## 2. Champs communs (posés par `event_finalize`)

| Champ | Contenu |
|---|---|
| `ecs.version` | `8.17.0`, défini **une seule fois** (`collectors/vector/conf.d/vector.yaml`) |
| `event.ingested` | Heure de passage dans Vector |
| `event.original` | Brut **tel que reçu**, borné à **32 Kio** (au-delà : tronqué, étiquette `original_truncated`) |
| `event.hash` | SHA-256 de l'**identité** de l'événement (§3), en hexadécimal |
| `@timestamp` | Heure de l'événement à la source (inchangé) |
| `event.module`, `event.dataset` | Source (`system`, `auditd`, `windows`, `aws`, `o365`, `nginx`, `firewall`, `suricata`, `unknown`) |

**Brut capturé par source** (`event.original`) :

| Source | Brut |
|---|---|
| syslog (Linux, nginx), fichiers (firewall ulogd, Suricata EVE) | La ligne reçue (`message`) |
| auditd | Toutes les lignes de l'événement, jointes par un saut de ligne (`reduce`) |
| Rejeu HTTP (Windows, CloudTrail, M365) | Le JSON reçu, **sans** les champs ajoutés par Vector (`replay_path`, `source_type`, `timestamp`) |
| Événement témoin (`oversized`), rejeu inconnu | Le document lui-même (pas de brut) |

**Index** : `event.original` est un `keyword` **non indexé** (`index: false`, `doc_values: false`) : conservé dans `_source`, il n'occupe ni index inversé ni colonne. Exception : les index d'événements existant au moment de la mise à jour avaient déjà reçu le champ par mapping dynamique (indexé, 1 024 caractères au plus) ; les index suivants, créés chaque jour, prennent le template.

**Mesure** (lab, 2026-12-19, `check_ingestion.ps1`) : sur 90 documents récents, `_source` fait 1 409 octets en moyenne, dont 326 pour `event.original` (23 %). C'est une mesure de la taille JSON de `_source` sur un petit échantillon, pas une mesure de l'occupation disque, qui dépend de la compression.

## 3. Identité d'un événement et déduplication

```text
event.hash = SHA-256( JSON { "module": event.module, "host": host.name,
                             "timestamp": @timestamp, "original": brut complet } )
```

L'empreinte identifie un **événement**, pas un document : un même événement réémis (nouvel essai de Vector, client de rejeu qui renvoie un lot) produit la même empreinte, et :

- **OpenSearch** : `_id = event.hash` : le second envoi remplace le premier document au lieu d'en créer un autre ;
- **NATS** : `Nats-Msg-Id = event.hash` : JetStream ignore le second message pendant la fenêtre de déduplication du stream `EVENTS` (120 s, valeur par défaut constatée) ; la corrélation ne le compte pas deux fois.

**Conséquence assumée** : deux enregistrements **strictement identiques** (même brut, même horodatage, même hôte) sont considérés comme un seul. Le jeu OTRF `psh_lsass_memory_dump_comsvcs` contient 9 lignes en double sur 184 : elles sont fusionnées. Pour le syslog, l'horodatage est à la microseconde : deux lignes distinctes ne se confondent pas en pratique.

`event.hash` sert à la déduplication et à rattacher un document à son brut. Ce n'est **pas** une preuve d'intégrité : qui peut écrire un document peut recalculer l'empreinte. L'intégrité des décisions est assurée par le journal d'audit chaîné ([SOAR.md](SOAR.md)).

## 4. Validation par le moteur et DLQ

Avant toute analyse, `siem-engine` valide chaque message (`engine/crates/siem-engine/src/validate.rs`) :

| Raison (`reason`) | Règle |
|---|---|
| `json` | JSON lisible |
| `not_object` | Objet JSON |
| `depth` | Profondeur ≤ 32 |
| `timestamp` | `@timestamp` présent, au format RFC 3339 |
| `module` | `event.module` : 1 à 32 caractères parmi `a-z`, `0-9`, `_` (sert d'étiquette de métrique) |

Un événement invalide n'est **ni analysé ni jeté** : il est copié dans le stream NATS **`DLQ`** (sujet `dlq.events`, 7 jours, 256 Mo), avec ses en-têtes :

| En-tête | Contenu |
|---|---|
| `Siem-Dlq-Reason` | Raison ci-dessus |
| `Siem-Dlq-Stream-Seq` | Position d'origine dans `EVENTS` |
| `Siem-Dlq-Subject` | Sujet d'origine (`events.<module>`) |
| `Nats-Msg-Id` | `dlq-events-<position>` : une redistribution n'ajoute pas de doublon |

Si la DLQ est indisponible, le message est remis en file (NAK) : rien n'est perdu. Métrique `siem_events_invalid_total{reason}` ; alerte d'exploitation `SiemEvenementsInvalides`.

Lire la DLQ (CLI `nats` de l'image d'initialisation, compte `admin`) :

```powershell
docker compose run --rm --no-deps -e NATS_URL=tls://nats:4222 -e NATS_CA=/certs/ca.crt -e NATS_CERT=/certs/admin.crt -e NATS_KEY=/certs/admin.key -e NATS_USER=admin -e NATS_PASSWORD --entrypoint nats siem-init stream view DLQ
```

(avec `$env:NATS_PASSWORD` égal à `NATS_ADMIN_PASSWORD` de `.env`).

## 5. Vérification

- `vector test` (`./scripts/test_vector.ps1`) : brut capturé par source, métadonnées de Vector exclues, empreinte déterministe, copie de l'identifiant pour OpenSearch.
- Tests Rust : chaque raison de rejet.
- `./scripts/check_ingestion.ps1` (lab) : champs présents sur chaque source récente, `_id = event.hash`, un événement envoyé deux fois donne un document et un événement analysé, un événement malformé injecté dans NATS part en DLQ avec sa raison.
