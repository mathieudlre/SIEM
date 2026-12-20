# Architecture cible

> **Statut :** validée le 2026-12-14. Ce qui est marqué « nouveau » est implémenté au fil des lots de la roadmap.
> Point de départ : l'architecture actuelle décrite dans [AUDIT.md §3](AUDIT.md#3-architecture-actuelle-telle-que-vérifiée).
> Décisions : [ADR](adr/README.md). Ordre de réalisation : [ROADMAP.md](ROADMAP.md).

## 1. Principes

1. **Évolution, pas réécriture.** Les services existants restent ; on ajoute ce qui manque (état métier, API humaine, IA) et on durcit (mTLS, RBAC, audit, sauvegardes).
2. **Le déterministe décide, l'IA assiste.** Toute alerte vient de règles testées (Sigma, corrélation, statistique explicable) ; l'IA résume, explique, priorise et suggère.
3. **Données immuables d'un côté, état mutable de l'autre.** OpenSearch pour les événements et les alertes (ajout seul) ; PostgreSQL pour les statuts, incidents et décisions (ADR-0004).
4. **Un seul point d'entrée humain** (`siem-api`), un seul service capable d'agir sur des machines (`siem-soar` via les agents), aucun service avec tous les droits.
5. **Tout ce qui vient d'un log est hostile** : validé, borné, échappé, jamais exécuté ni interprété comme une instruction.
6. **Chaque nouvelle brique justifie un besoin** (ADR-0002) ; **chaque fonctionnalité arrive avec ses tests**.

## 2. Vue d'ensemble

```mermaid
flowchart LR
  subgraph SRC[Sources]
    LNX[Linux syslog et auditd]
    WIN[Windows Sysmon et Security]
    CLD[CloudTrail et M365]
    NET[Suricata, nftables, Zeek option]
    WEBL[nginx]
  end
  subgraph ING[Collecte et normalisation]
    VEC[Vector<br/>VRL vers ECS<br/>event.original et event.hash]
  end
  subgraph BUS[Bus]
    NATS[(NATS JetStream<br/>EVENTS, ALERTS, DLQ<br/>KV CORRELATION)]
  end
  subgraph DET[Analyse temps réel]
    ENG[siem-engine<br/>validation, IOC, Sigma,<br/>corrélation, statistiques,<br/>ATT&CK, risque]
  end
  subgraph STO[Stockage]
    OS[(OpenSearch<br/>événements, alertes,<br/>santé, audit)]
    PG[(PostgreSQL<br/>état des alertes, incidents,<br/>audit, analyses IA)]
  end
  subgraph APP[Services]
    API[siem-api<br/>auth, RBAC, OpenAPI,<br/>triage, incidents]
    SOAR[siem-soar<br/>playbooks, exécution]
    NOTIF[siem-notify]
    AI[siem-ai<br/>UEBA, assistant]
    LLM[Ollama local]
  end
  subgraph UI[Humains]
    OSD[OpenSearch Dashboards<br/>exploration]
    WEBUI[Interface de triage]
    CLI[siemctl]
  end
  AG[lab-agent sur les hôtes]
  SRC --> VEC
  VEC --> OS
  VEC --> NATS
  NATS --> ENG
  ENG --> OS
  ENG --> NATS
  NATS --> NOTIF
  NATS --> SOAR
  NATS --> API
  SOAR -->|mTLS| AG
  API --> PG
  API -->|lecture| OS
  API -->|mTLS, décisions| SOAR
  AI -->|outils en lecture| API
  AI --> LLM
  WEBUI --> API
  CLI --> API
  OSD --> OS
```

## 3. Composants

Légende : **Existant** (inchangé), **Évolution** (existant modifié), **Nouveau**.

| Composant demandé | Réalisation | État |
|---|---|---|
| Log Collectors | Vector, rsyslog, ulogd, Suricata, `siemctl replay` | Évolution |
| Ingestion API | `http_server` de Vector (rejeu, NXLog) | Évolution (TLS, limitation de débit) |
| Message Queue | NATS JetStream | Évolution (DLQ, KV, mTLS, droits) |
| Normalization Engine | Transformations VRL de Vector | Évolution (brut, hachage) |
| Enrichment Engine | `siem-intel` (+ actifs) dans `siem-engine` | Évolution |
| Detection Engine | `siem-sigma` + statistiques | Évolution |
| Correlation Engine | `siem-correlate` | Évolution (état persistant) |
| Risk Engine | `siem-attack::risk` + risque par entité | Évolution |
| AI Engine | `siem-ai` + Ollama | **Nouveau** (profil `ai`) |
| Alert Manager | `siem-notify` + cycle de vie dans `siem-api` | Évolution + nouveau |
| Incident Manager | `siem-api` + PostgreSQL | **Nouveau** |
| SOAR Engine | `siem-soar` + `lab-agent` | Évolution |
| Storage Engine | OpenSearch + PostgreSQL + snapshots | Évolution + nouveau |
| Authentication Service | crate `siem-auth` (dans `siem-api` et `siem-soar`) | **Nouveau** |
| API Gateway | `siem-api` (pas de passerelle séparée : YAGNI) | **Nouveau** |
| SOC Dashboard | OpenSearch Dashboards + interface de triage | Évolution + nouveau |
| Monitoring Service | Prometheus + règles d'alerte (+ Grafana optionnel) | Évolution |

### 3.1 Fiches des composants

Les contraintes de performance sont des **objectifs à mesurer** (voir [BENCHMARKS.md](BENCHMARKS.md)), pas des résultats.

#### Collecte, ingestion et normalisation (Vector)
- **Responsabilités :** recevoir (syslog TCP/UDP, fichiers, HTTP), parser, convertir en ECS, conserver le brut, calculer `event.hash`, publier.
- **Entrées / sorties :** logs bruts → documents `siem-events-<module>-AAAA.MM.JJ` + messages `events.<module>` avec `Nats-Msg-Id = event.hash`.
- **Interfaces :** syslog 5140, HTTP 8080 (TLS + Basic), API 8686, métriques 9598.
- **Dépendances :** OpenSearch, NATS, secrets.
- **Sécurité :** compte OpenSearch en écriture `siem-events-*` seulement ; compte NATS en publication `events.>` seulement ; limitation de débit sur le rejeu ; taille maximale des messages.
- **Performance :** buffers disque, `when_full: block` (pas de perte silencieuse) ; objectif à mesurer : débit soutenu du lab sans croissance du buffer.
- **Tests :** `vector test` par source (positif + négatif), `vector validate` en CI.
- **Erreurs :** ligne non parsable → indexée avec `tags: [unparsed]` (comportement actuel conservé).

#### Bus (NATS JetStream)
- **Responsabilités :** découpler, garder, rejouer, dédupliquer.
- **Flux :** `EVENTS` (`events.>`), `ALERTS` (`alerts.>`), **nouveau** `DLQ` (`dlq.>`), bucket KV `CORRELATION`.
- **Sécurité :** mTLS, un compte par service, compte `nats-admin` pour l'init seulement (ADR-0007).
- **Erreurs :** alertes Prometheus sur remplissage et retard ; `discard old` conservé mais **surveillé**.

#### Moteur (`siem-engine`) : validation, enrichissement, détection, corrélation, risque
- **Responsabilités :** pipeline de §5 ; produire des alertes ECS déterministes.
- **Entrées / sorties :** `events.>` → `siem-alerts-*` + `alerts.<niveau>` ; invalides → `dlq.events`.
- **Interfaces :** NATS, OpenSearch (`_bulk`), métriques 9100.
- **Sécurité :** aucun privilège système ; compte OpenSearch en écriture sur ses index ; entrées bornées (taille, profondeur JSON).
- **Performance :** traitement par lots ; enrichissement externe **hors du chemin critique** (budget de temps par lot) ; état borné.
- **Tests :** cas de règles, scénarios de corrélation, tests de propriété sur la validation, test d'intégration NATS + OpenSearch (conteneurs éphémères en CI).
- **Erreurs :** échec d'écriture → NAK et nouvel essai (existant) ; message illisible → DLQ (au lieu de `Term` seul) ; règle invalide → refus de démarrer (existant).

#### Notifications (`siem-notify`)
- **Évolution :** état de regroupement dans NATS KV (ADR-0012) ; canal webhook générique ; réception des alertes d'exploitation Prometheus.

#### API et interface (`siem-api`, nouveau)
- **Responsabilités :** authentification, RBAC, cycle de vie des alertes, incidents, recherche bornée, décisions SOAR, outils en lecture pour l'IA, rapports.
- **Entrées / sorties :** HTTP JSON (OpenAPI) ; lit OpenSearch ; écrit PostgreSQL ; appelle `siem-soar` (mTLS) ; consomme `alerts.>` pour créer `alert_state` et proposer le regroupement en incidents.
- **Sécurité :** voir ADR-0006 ; requêtes de recherche **paramétrées** (pas de DSL libre), bornées en taille de résultat et en durée ; en-têtes de sécurité (CSP stricte, `X-Content-Type-Options`, `frame-ancestors 'none'`).
- **Tests :** tests d'autorisation par route et par rôle, tests de transitions d'état, contrat OpenAPI.
- **Erreurs :** PostgreSQL indisponible → 503 explicite, aucune décision perdue ; OpenSearch indisponible → lecture dégradée signalée.

#### SOAR (`siem-soar`, `lab-agent`)
- **Évolution :** API interne seulement (mTLS, appelée par `siem-api`) ; identité de l'approbateur transmise et vérifiée ; règle des quatre yeux ; journal chaîné (ADR-0008) ; action « collecte de preuves » en lecture seule (P4).
- **Invariants conservés :** `SOAR_MAX_MODE`, validation double des cibles, commandes sans shell, cibles protégées, rollback.

#### IA (`siem-ai`, nouveau, profil `ai`)
- Voir §7 et ADR-0009.

#### Stockage
- **OpenSearch :** index existants + `siem-audit` ; snapshots planifiés (Snapshot Management) vers un volume dédié ; rôles lecture pour les analystes.
- **PostgreSQL :** schéma §8 ; migrations versionnées ; `pg_dump` planifié ; un compte par service.

#### Observabilité
- Prometheus + fichiers de règles testés par `promtool` ; alertes vers `siem-notify` ; tableau de bord « santé » existant (OSD) ; Grafana optionnel.

## 4. Flux de données

```mermaid
flowchart TB
  RAW[Log brut] --> V1[Vector : parsing et ECS]
  V1 -->|event.original, event.hash| SPLIT{Double écriture}
  SPLIT -->|recherche brute| IDX[(siem-events-*)]
  SPLIT -->|Nats-Msg-Id = event.hash| EV[(stream EVENTS)]
  EV --> E[siem-engine]
  E -->|invalide| DLQ[(stream DLQ)]
  E -->|alertes| AIDX[(siem-alerts-*)]
  E -->|alertes| AL[(stream ALERTS)]
  AL --> N[siem-notify] --> CH[Discord, email]
  AL --> S[siem-soar] --> ACT[(siem-soar-actions)]
  AL --> API[siem-api] --> PG[(PostgreSQL)]
  API -.->|statut recopié| AIDX
  S --> AUD[(journal d'audit chaîné)]
  API --> AUD
```

## 5. Traitement d'un événement

```mermaid
sequenceDiagram
  autonumber
  participant V as Vector
  participant N as NATS EVENTS
  participant E as siem-engine
  participant I as Threat intel
  participant O as OpenSearch
  participant A as NATS ALERTS
  V->>N: publie events.module (Nats-Msg-Id)
  E->>N: fetch d'un lot
  loop chaque message
    E->>E: valider (taille, champs, types)
    alt invalide
      E->>N: publie dlq.events puis ACK
    else valide
      E->>E: IOC locaux (hors ligne)
      E->>E: Sigma (logsource calculé)
      E->>E: corrélation et statistiques (temps de l'événement)
    end
  end
  E->>E: ATT&CK puis risque
  E->>I: TI externe (budget de temps borné, cache)
  I-->>E: verdicts ou délai dépassé
  E->>O: _bulk des alertes (ID déterministes)
  E->>A: publie alerts.niveau (Nats-Msg-Id)
  alt écriture réussie
    E->>N: ACK du lot
    E->>E: instantané KV de la corrélation
  else échec
    E->>N: NAK avec délai
  end
```

## 6. Génération d'une alerte et cycle de vie

```mermaid
flowchart TB
  M[Correspondance Sigma] --> SIL{Règle référencée par une corrélation<br/>avec generate false ?}
  SIL -->|oui| CORR[Alimente la corrélation seulement]
  SIL -->|non| BUILD[Construire l'alerte ECS]
  CORR --> TRIG{Seuil ou séquence atteint ?}
  TRIG -->|oui| BUILD
  TRIG -->|non| STOP[Pas d'alerte]
  STAT[Détection statistique<br/>nouveau terme, pic] --> BUILD
  UEBA[Anomalie UEBA siem-ai] -->|niveau low| BUILD
  BUILD --> ENR[ATT&CK, TI, actifs]
  ENR --> RISK[Score de risque expliqué]
  RISK --> ER[Risque cumulé de l'entité]
  ER --> RBA{Seuil RBA franchi ?}
  RBA -->|oui| RBAAL[Alerte RBA]
  RISK --> OUT[OpenSearch et NATS]
  RBAAL --> OUT
  OUT --> ST[alert_state : new]
  ST --> GRP{Regroupement en incident ?<br/>même entité, fenêtre, règle liée}
  GRP -->|oui| INC[Incident existant ou nouveau]
  GRP -->|non| Q[File de triage]
```

```mermaid
stateDiagram-v2
  [*] --> new
  new --> acknowledged: analyste prend l'alerte
  new --> closed: fermeture directe avec verdict
  acknowledged --> in_progress
  in_progress --> closed: verdict true_positive, false_positive ou benign
  acknowledged --> closed
  closed --> in_progress: réouverture avec motif
  closed --> [*]
```

## 7. Cycle de vie d'un incident

```mermaid
stateDiagram-v2
  [*] --> open: création manuelle ou regroupement automatique
  open --> triage: assigné à un analyste
  triage --> investigating: confirmé
  triage --> closed: faux positif
  investigating --> containment: action de réponse proposée
  containment --> investigating: action refusée ou défaite
  containment --> eradication: actions exécutées et vérifiées
  eradication --> recovery
  recovery --> post_incident: rapport et leçons
  post_incident --> closed
  closed --> [*]
  note right of containment
    Toute action passe par siem-soar :
    mode plafonné, approbation,
    quatre yeux pour isolate_host
  end note
```

Chaque transition est enregistrée dans le journal d'audit (auteur authentifié, horodatage, motif). La timeline d'un incident fusionne : alertes rattachées, événements cités, commentaires, actions SOAR, preuves, analyses IA.

## 8. Modèle de données

Les événements et alertes restent dans OpenSearch ; PostgreSQL les référence par leur identifiant (`alert_id` = UUID v5 actuel).

```mermaid
erDiagram
  OS_EVENT ||--o{ OS_ALERT : "déclenche"
  OS_ALERT ||--|| ALERT_STATE : "état"
  INCIDENT ||--o{ INCIDENT_ALERT : "regroupe"
  ALERT_STATE ||--o{ INCIDENT_ALERT : "rattachée"
  INCIDENT ||--o{ COMMENT : "contient"
  INCIDENT ||--o{ EVIDENCE : "contient"
  INCIDENT ||--o{ TASK : "contient"
  INCIDENT ||--o{ AI_ANALYSIS : "analysé par"
  OS_ALERT ||--o{ SOAR_ACTION : "déclenche"
  INCIDENT ||--o{ SOAR_ACTION : "rattachée"
  AUDIT_LOG }o--|| ACTOR : "écrit par"

  OS_EVENT {
    string event_id
    string event_hash
    string event_original
    timestamp ts
  }
  OS_ALERT {
    uuid alert_id
    string rule_id
    string level
    int risk_score
  }
  ALERT_STATE {
    uuid alert_id PK
    string status
    string assignee
    string verdict
    timestamp first_seen
    timestamp updated_at
    int version
  }
  INCIDENT {
    uuid id PK
    string title
    string severity
    string status
    string assignee
    timestamp opened_at
    timestamp closed_at
  }
  INCIDENT_ALERT {
    uuid incident_id FK
    uuid alert_id FK
    string added_by
  }
  COMMENT {
    uuid id PK
    uuid incident_id FK
    string author
    string body
    timestamp at
  }
  EVIDENCE {
    uuid id PK
    uuid incident_id FK
    string kind
    string sha256
    string location
    string collected_by
  }
  TASK {
    uuid id PK
    uuid incident_id FK
    string title
    string status
    string assignee
  }
  AI_ANALYSIS {
    uuid id PK
    string subject_type
    uuid subject_id
    string model
    string prompt_hash
    string output_json
    string validation
    string requested_by
  }
  SOAR_ACTION {
    uuid id PK
    string playbook_id
    string kind
    string target
    string status
  }
  AUDIT_LOG {
    bigint seq PK
    string actor
    string actor_type
    string action
    string object_id
    string prev_hash
    string hash
  }
  ACTOR {
    string username
    string role
  }
```

Notes :
- `ACTOR` n'est **pas** une table : les comptes vivent dans le fichier d'utilisateurs (ADR-0006) ; la base ne stocke que des noms.
- `SOAR_ACTION` reste dans l'index `siem-soar-actions` (existant) ; le lien avec l'incident est ajouté.
- `version` sur `ALERT_STATE` : contrôle de concurrence optimiste.
- Le détail des champs ECS sera documenté dans `docs/DATA_SCHEMA.md` (lot 5).

## 9. Moteur IA

```mermaid
sequenceDiagram
  autonumber
  actor U as Analyste
  participant API as siem-api
  participant AI as siem-ai
  participant L as Ollama local
  participant PG as PostgreSQL
  U->>API: Résumer l'incident X (rôle analyst)
  API->>API: quota utilisateur, audit de la demande
  API->>AI: requête (incident_id, utilisateur)
  AI->>API: outils en lecture : incident, alertes, événements cités (bornés)
  API-->>AI: données JSON (pseudonymisées si fournisseur distant)
  AI->>AI: prompt = instructions fixes + données délimitées
  AI->>L: génération, sortie JSON imposée, délai maximal
  L-->>AI: réponse
  AI->>AI: validation du schéma et des citations
  alt valide
    AI-->>API: résumé, hypothèses, citations, suggestions
  else invalide
    AI-->>API: rejet motivé (non vérifié)
  end
  API->>PG: ai_analysis et journal d'audit
  API-->>U: résultat marqué Généré par IA, avec sources cliquables
  Note over U,API: Une suggestion d'action devient au mieux une proposition SOAR en mode approval
```

UEBA (périodique, lot 11) : `siem-ai` lit des agrégats horaires par compte (connexions réussies et échouées, adresses et hôtes distincts, rareté de l'heure) dans OpenSearch, avec un compte en lecture seule, applique ECOD et publie ses anomalies comme **événements** (`events.ueba`) ; la règle Sigma `ueba_behavior_anomaly` en fait des alertes `low` expliquées par dimension. Les modèles sont versionnés ; l'évaluation est dans [AI_ENGINE.md](AI_ENGINE.md).

## 10. Déploiement

```mermaid
flowchart TB
  subgraph HOST[Poste Windows, Docker Desktop, WSL2]
    subgraph BACK[réseau siem-backend]
      OS[(OpenSearch)]
      OSD[Dashboards]
      NATS[(NATS)]
      ENG[siem-engine]
      NOT[siem-notify]
      PROM[Prometheus]
      MAIL[Mailpit]
    end
    subgraph CTRL[réseau siem-control, internal]
      PG[(PostgreSQL)]
      API[siem-api]
      SOAR[siem-soar]
    end
    subgraph AINET[réseau siem-ai, internal, profil ai]
      AI[siem-ai]
      OLL[Ollama]
    end
    subgraph LAB[réseau siem-lab, internal, profil lab]
      VIC[victim-linux et lab-agent]
      ATT[attacker]
    end
    VEC[Vector]
    INIT[certs-init et siem-init]
    SNAP[(volume snapshots)]
  end
  VEC --- BACK
  VEC --- LAB
  SOAR --- BACK
  SOAR ---|mTLS| LAB
  API --- BACK
  AI ---|API seulement| CTRL
  OS --- SNAP
  USER[Navigateur et siemctl] -->|127.0.0.1 seulement| API
  USER -->|127.0.0.1 seulement| OSD
```

- Tous les ports publiés restent liés à `127.0.0.1`.
- `siem-ai` et Ollama n'ont **aucune route vers Internet** (réseau `internal`) ; les modèles sont téléchargés à la construction de l'image ou chargés depuis un volume.
- Kubernetes : démonstration optionnelle du socle seulement (ADR-0011).

## 11. Ce qui ne change pas

- ECS, Sigma, rsigma, NATS, OpenSearch, Vector, Rust (ADR-0001 à 0003).
- Identifiants d'alerte déterministes et livraison au moins une fois.
- `SOAR_MAX_MODE=dry-run` par défaut ; agents sans shell ; cibles protégées.
- Règles et playbooks en YAML versionné, chargés en lecture seule.
