# Matrice des fonctionnalités et améliorations priorisées

> Issue de l'audit de phase 1 ([AUDIT.md](AUDIT.md)) et de l'analyse des références ([REPOSITORY_ANALYSIS.md](REPOSITORY_ANALYSIS.md)).
> **[V]** = vérifié dans le code · **[H]** = hypothèse à valider.
> **Complexité :** S (≤ 1 jour) · M (2 à 5 jours) · L (1 à 2 semaines) · XL (> 2 semaines). Ce sont des **estimations**, pas des mesures.
> **Impact :** effet attendu sur la sécurité, la valeur SOC ou la crédibilité du portfolio.

## 1. Tableau comparatif

| Fonctionnalité | État actuel | Référence | Bonne pratique identifiée | Amélioration proposée | Priorité | Complexité | Impact |
|---|---|---|---|---|---|---|---|
| Authentification analyste | Jeton unique partagé, nom libre [V] | DFIR-IRIS, OpenSearch Security | Comptes nominatifs, rôles | Comptes + rôles, approbateur ≠ demandeur | **P0** | M | Élevé |
| Chiffrement interne | TLS OpenSearch [V] ; HTTP clair SOAR↔agent, rejeu, NATS [V] | Wazuh (agent ↔ manager chiffré) | mTLS avec une CA interne | mTLS via la CA `certs-init` existante | **P0** | M | Élevé |
| Moindre privilège NATS | `$JS.API.>` pour Vector et moteur [V] | NATS (permissions par sujet) | Compte admin séparé | Compte `nats-admin` pour l'init, droits minimaux | **P0** | S | Moyen |
| CI/CD | Aucune [V] | Sentora, AiSOC, SigmaHQ | Tests + lint + scan à chaque push | GitHub Actions : test, clippy, fmt, `vector test`, `cargo deny`, Trivy, gitleaks | **P0** | S | Élevé |
| Journal d'audit | `siem-soar-actions` modifiable par le SOAR [V] | IRIS (activités), OpenSearch audit log | Journal append-only | `create` seulement + chaînage SHA-256 | **P0** | M | Moyen |
| Sauvegarde / restauration | Aucune [V] | OpenSearch Snapshot Management | Snapshots planifiés + test de restauration | Dépôt `fs`, politique SM, script de restauration testé | **P0** | S | Élevé |
| Alerting d'exploitation | Métriques sans règles [V] | Prometheus | Règles versionnées | Règles (source muette, lag, stream plein, erreurs) | **P0** | S | Élevé |
| Collecte multisource | 8 sources dont 3 rejouées [V] | Vector, OTel, Fluent Bit | Buffers, backpressure | **Conserver** ; ajouter `throttle` sur le rejeu | P1 | S | Faible |
| Déduplication en entrée | Aucune côté Vector → NATS [V] | Vector `jetstream.headers.message_id` | ID idempotent | Empreinte VRL en `Nats-Msg-Id` | P1 | S | Moyen |
| Normalisation | ECS 8.17 en VRL, testée [V] ; pas d'`event.original` [V] | ECS, OCSF | Brut conservé, schéma validé | `event.original`, `event.hash`, `event.ingested` ; validation + file d'erreurs dans le moteur | P1 | M | Moyen |
| Indexation et recherche | OpenSearch + ISM [V] ; pas d'API propre [V] | OpenSearch | API de lecture documentée | API REST en lecture (alertes, incidents, recherche bornée) + OpenAPI | P1 | M | Moyen |
| Moteur de règles Sigma | rsigma, tests obligatoires [V] | SigmaHQ, pySigma | Tests en CI | **Conserver** ; exploiter `status` des règles | P1 | S | Faible |
| Corrélation | 4 types Sigma, en mémoire [V] | Spécification Sigma, ElastAlert | État persistant | État en NATS KV, rechargement à chaud | P1 | L | Moyen |
| Risk scoring | Par alerte, bonus fixes, explication [V] | RBA (Splunk), autosiem | Risque cumulé par entité | Index de risque par entité + seuil → alerte RBA | P1 | M | Élevé |
| Gestion des alertes | Pas de statut ni d'assignation [V] | IRIS, OpenSearch Alerting | Cycle de vie | Statut, assignation, verdict, commentaires | P1 | M | Élevé |
| Gestion des incidents | Inexistante [V] | DFIR-IRIS | Cas, timeline, preuves, rapport | Module incidents (modèle de données à valider par ADR) | P1 | L | Élevé |
| Dashboard SOC | 4 dashboards OSD as code [V] | Wazuh Dashboard | — | **Conserver** ; vue « file de triage » quand FUN-01 existe | P1 | S | Moyen |
| Enrichissement TI | IP seulement, IOC sans expiration [V] | MISP (décroissance), OpenCTI | Confiance décroissante, types multiples | `valid_until`, décroissance, domaines et hachés | P1 | M | Moyen |
| ATT&CK | v20.1, révocations gérées [V] | attack-stix-data | — | Rapport de couverture généré | P1 | S | Moyen |
| Détection d'anomalies / UEBA | **Lots 10 et 11** : nouveau terme et pic (moteur), UEBA ECOD par compte (`siem-ai`) [V] | PyOD (ECOD, IForest), ElastAlert (nouveau terme, pic) | Statistique simple d'abord | Règles « nouveau terme » / « pic » déterministes, puis service UEBA Python hors ligne | P2 | L | Élevé |
| Assistant SOC / résumé | **Lots 12a et 12b** : résumés vérifiés et cités, recherche en langage naturel par plan vérifié, priorisation par les verdicts, fournisseur distant pseudonymisé (optionnel) [V] | Ollama, Sentora, AiSOC | LLM local, traçabilité, validation humaine | Service IA en lecture seule, sorties JSON validées, citations d'événements | P2 | L | Élevé |
| Évaluation IA | **Lots 11 et 12a** : UEBA sur données synthétiques, assistant face à 20 injections [V] | autosiem (scénarios d'évaluation) | Jeu d'évaluation versionné | Scénarios synthétiques + tests d'injection de prompt | P2 | M | Moyen |
| Benchmarks | Aucun [V] | — | Protocole reproductible | Générateur de charge + `docs/BENCHMARKS.md` | P3 | M | Moyen |
| IaC / Kubernetes | **Lot 13a** : Compose (cible) ; manifestes Kustomize de démonstration (couche applicative), validés en CI et sur un k3s jetable [V] | wazuh-kubernetes, OpenTofu | — | Optionnel : manifestes/Helm de démonstration | P3 | L | Faible |
| SOAR | 3 actions, 3 modes, journal [V] | Shuffle, Cortex | Actions découplées | Action « collecte de preuves » en lecture seule | P4 | M | Moyen |
| Multi-tenant | Absent | AiSOC | — | **Non recommandé** pour un lab (YAGNI) | P4 | XL | Faible |
| Inventaire d'actifs | **Lot 13b** : inventaire versionné (`config/assets/assets.yml`, criticité, responsable) pondérant la priorité de tri ; liste critique du moteur (`risk.yml`) vérifiée cohérente [V] | Security Onion, OpenCTI | — | Fichier d'actifs (criticité, propriétaire, zone) utilisé par le risque | P4 | M | Moyen |

## 2. Liste priorisée détaillée

### P0 — Sécurité et fiabilité

#### P0-1 · Comptes nominatifs et RBAC sur le SOAR (SEC-01, SEC-05)
- **Problème :** un seul jeton ; la signature d'une décision est un texte libre.
- **Composants :** `engine/crates/siem-soar/src/api.rs`, `siemctl/src/soar.rs`, `config/init/init.sh` (rôles OpenSearch).
- **Référence :** gestion des utilisateurs et des droits par cas de [DFIR-IRIS](https://github.com/dfir-iris/iris-web/tree/HEAD/iris-backend).
- **Solution :** fichier d'utilisateurs (hachés Argon2id, rôles `viewer` / `responder` / `admin`) chargé par le SOAR ; jeton API par utilisateur pour `siemctl` ; `isolate_host` exige un approbateur différent du premier valideur. Rôles OpenSearch `soc_analyst` (lecture `siem-*`) et `soc_engineer`.
- **Alternatives :** OIDC (Keycloak) — plus réaliste, mais une brique lourde de plus ; proxy d'authentification devant le SOAR.
- **Dépendances :** crate `argon2`.
- **Risque de régression :** `check_phase6.ps1` et `siemctl` à adapter.
- **Validation :** tests unitaires (rôle insuffisant → 403, même utilisateur ne peut pas approuver deux fois une action à 4 yeux), mise à jour de `check_phase6.ps1`.

#### P0-2 · mTLS pour les canaux internes (SEC-02, SEC-04)
- **Problème :** jeton de l'agent et mot de passe de rejeu en clair sur le réseau de l'attaquant ; NATS en clair.
- **Composants :** `config/init/certs.sh`, `lab-agent`, `siem-soar/src/backends.rs`, `collectors/vector/conf.d/vector.yaml`, `config/nats/nats-server.conf`.
- **Solution :** émettre des certificats clients/serveurs avec la CA existante ; l'agent exige un certificat client `CN=siem-soar` (en plus du jeton) ; `http_server` Vector en TLS ; NATS en TLS.
- **Alternatives :** WireGuard entre conteneurs (plus complexe) ; retirer `NET_RAW` à l'attaquant (casse `nmap -sS`).
- **Validation :** test dans le lab : depuis `attacker`, une requête sans certificat client est refusée ; `check_phase6.ps1` passe.
- **Hypothèse à confirmer d'abord :** l'interception par usurpation ARP (test dans le lab uniquement).

#### P0-3 · Moindre privilège NATS (SEC-03)
- **Solution :** compte `nats-admin` réservé à `siem-init` ; `vector` limité à la publication sur `events.>` plus les sujets d'API JetStream réellement nécessaires (à établir par test) ; retrait de `$KV.>` tant qu'il n'est pas utilisé ; mot de passe de l'init passé par contexte `nats` plutôt qu'en argument.
- **Validation :** `check_phase7.ps1` étendu : Vector ne peut pas exécuter `stream delete EVENTS`.

#### P0-4 · CI minimale (SEC-09, QA-03)
- **Solution :** workflow GitHub Actions : `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `vector test` (image officielle), `cargo deny check` (licences + avis de sécurité), Trivy sur les images construites, gitleaks ; Dependabot pour Cargo, Docker et Actions ; actions épinglées par SHA.
- **Référence :** [trivy-action](https://github.com/aquasecurity/trivy-action/blob/HEAD/action.yaml), [workflow Trivy de Sentora](https://github.com/d3vhex/Sentora/blob/HEAD/.github/workflows/trivy.yml).
- **Validation :** CI verte sur `main` ; une règle Sigma sans cas de test fait échouer la CI.

#### P0-5 · Journal d'audit infalsifiable (SEC-06)
- **Solution :** chaque transition d'action SOAR écrite comme un **nouveau document** (opération `create`) avec `prev_hash` ; le rôle `siem_soar` perd `crud` au profit de `create_doc` + lecture ; commande `siemctl audit verify` qui recalcule la chaîne.
- **Risque :** la vue « état courant » doit être recalculée (agrégation ou index séparé).

#### P0-6 · Sauvegarde et restauration (REL-01)
- **Solution :** volume `snapshots`, `path.repo` dans `opensearch.yml`, dépôt enregistré par `siem-init`, politique Snapshot Management quotidienne ; `scripts/restore.ps1` ; test de restauration documenté (dans `docs/DEPLOYMENT.md`).
- **Validation :** sauvegarde, suppression d'un index d'alertes, restauration, comparaison du nombre de documents.

#### P0-7 · Alertes d'exploitation (REL-02, REL-06)
- **Solution :** `config/prometheus/rules/*.yml` : source muette > 15 min, lag NATS > seuil, stream `EVENTS` > 80 %, erreurs de sortie, groupes de corrélation abandonnés ; routage vers `siem-notify` (webhook) ou un Alertmanager léger ; test avec `promtool test rules`.

#### P0-8 · Petits correctifs (SEC-08, DEBT-01, DEBT-02)
- Comparaison à temps constant indépendante de la longueur (crate `subtle` ou comparaison de hachés), mutualisée dans une petite crate ; décodeur Base64 remplacé par la crate `base64` ; limitation des essais d'authentification.

### P1 — Socle SIEM

| ID | Amélioration | Constat | Validation |
|---|---|---|---|
| P1-1 | **Cycle de vie des alertes** : statut (`new`, `acknowledged`, `in_progress`, `closed`), assignation, verdict (`true_positive`, `false_positive`, `benign`), commentaires, horodatages → calcul du MTTD / MTTR | FUN-01 | Tests d'API ; transitions interdites refusées |
| P1-2 | **Brut et intégrité** : `event.original` (borné), `event.hash`, `event.ingested` ; version ECS centralisée | SEC-07, DEBT-05 | `vector test` sur chaque source |
| P1-3 | **Déduplication en entrée** : `Nats-Msg-Id` depuis Vector | REL-05 | Rejouer deux fois le même lot → un seul message dans le stream |
| P1-4 | **Validation d'entrée** dans le moteur : champs obligatoires, tailles bornées, événements invalides vers un sujet `events.dlq` | FUN-08 | Tests unitaires ; métrique `siem_events_invalid_total` |
| P1-5 | **Gestion des incidents** : regroupement d'alertes en cas (par entité et fenêtre), timeline, preuves hachées, rapport Markdown/PDF | FUN-02 | Scénario bruteforce → un incident avec ses alertes |
| P1-6 | **État de corrélation persistant** (NATS KV) et rechargement à chaud des règles | REL-04 | Redémarrage pendant un bruteforce → l'alerte se déclenche quand même |
| P1-7 | **Risk-Based Alerting** : risque cumulé par entité sur 24 h avec décroissance, alerte quand un seuil est franchi | FUN-04 | Scénario : plusieurs alertes faibles → une alerte RBA |
| P1-8 | **TI hors du chemin critique** : budget de temps par lot, appels concurrents bornés | REL-03 | Fournisseur simulé lent (wiremock) → latence de détection bornée |
| P1-9 | **API de lecture** + OpenAPI : alertes, incidents, recherche bornée | FUN-03 | Tests d'API, contrat OpenAPI vérifié en CI |
| P1-10 | **Couverture ATT&CK** générée (`siemctl coverage`) et dashboard associé ; import contrôlé de règles SigmaHQ (avec leurs tests) | FUN-05 | Rapport reproductible |
| P1-11 | **TI enrichie** : `valid_until` et décroissance de la confiance des IOC, domaines et hachés | FUN-07 | Tests unitaires |
| P1-12 | **Cohérence README / code** : implémenter les profils `zeek` et `misp` ou retirer leur mention | QA-07 | Revue |

### P2 — Intelligence artificielle (après P0 et P1-1)

Principes non négociables : **l'IA ne détecte pas à la place des règles**, elle est **en lecture seule**, ses entrées (logs) sont **des données non fiables**, ses sorties sont **du JSON validé par schéma** qui **cite des identifiants d'événements vérifiables**, et toute action passe par le SOAR existant avec **validation humaine**.

| ID | Amélioration | Notes |
|---|---|---|
| P2-1 | Détections statistiques déterministes : « nouveau terme » (première connexion d'un utilisateur depuis un pays/ASN/hôte) et « pic » | Inspiré d'ElastAlert ; explicable, sans ML |
| P2-2 | Service UEBA (Python, PyOD ECOD / Isolation Forest) sur des agrégats par entité, exécuté périodiquement, qui **produit des alertes `low`** avec l'explication par dimension | Service séparé, compte OpenSearch en lecture + écriture d'un index dédié |
| P2-3 | Assistant SOC : résumé d'alerte / d'incident, proposition de requêtes, explication du score ; fournisseur **Ollama local par défaut**, distant en option avec anonymisation | Séparation instructions / données, outils en lecture seule, quotas de jetons et de temps |
| P2-4 | Priorisation assistée : classement des alertes à partir des verdicts d'analystes (P1-1) | Nécessite des données étiquetées : impossible avant P1-1 |
| P2-5 | Évaluation : scénarios synthétiques versionnés, tests d'injection de prompt dans les champs de logs, mesure de la fidélité des citations | Bloquant avant toute démonstration |

### P3 — Cloud et DevSecOps

| ID | Amélioration |
|---|---|
| P3-1 | Images épinglées par **digest**, SBOM (Syft ou `cargo cyclonedx`) publiées en artefacts de CI — **fait** : digests (lot 1), SBOM CycloneDX par image et des dépendances Rust et Python en artefacts (lot 13a) |
| P3-2 | Protocole de benchmark (EPS, latences, perte, ressources) et générateur de charge synthétique ; résultats **mesurés** seulement |
| P3-3 | Dashboard Grafana « santé de la plateforme » (optionnel ; Prometheus suffit) — **fait** (lot 13a, profil `observability`) |
| P3-4 | Kubernetes : manifestes ou chart Helm de démonstration, **sans** en faire la cible principale ; IaC en OpenTofu si un déploiement cloud est visé — **fait** pour la couche applicative (lot 13a) ; pas d'IaC cloud (aucun déploiement visé) |

### P4 — Fonctionnalités avancées

| ID | Amélioration |
|---|---|
| P4-1 | Action SOAR « collecte de preuves » (lecture seule, résultats hachés et rattachés à l'incident) |
| P4-2 | Inventaire d'actifs versionné (criticité, propriétaire, zone) utilisé par le risque et l'IA — **fait** pour la priorité de tri (lot 13b) ; pas encore pour le risque ni l'IA (DEBT-31) |
| P4-3 | Rapports personnalisables (gabarits Markdown) — **fait** : rapport SOC périodique, période et sections au choix, JSON ou Markdown (lot 13b) ; pas de gabarit libre |
| P4-4 | Import STIX/TAXII si une source réelle est disponible |
| P4-5 | Multi-tenant : **non recommandé** (YAGNI) |

## 3. Améliorations rapides et modifications structurantes

**Rapides (≤ 1 jour chacune, peu de risque) :** P0-3, P0-4, P0-6, P0-7, P0-8, P1-3, P1-12, P3-1.

**Structurantes (validation et ADR nécessaires avant de commencer) :**

| Sujet | Décision à prendre | Options |
|---|---|---|
| Stockage de l'état métier (alertes, incidents, utilisateurs) | Où vivent les données mutables ? | (a) index OpenSearch dédiés — aucune brique de plus ; (b) PostgreSQL — transactions et contraintes, une brique de plus |
| Authentification | Comptes locaux ou fournisseur d'identité ? | (a) fichier d'utilisateurs + Argon2id ; (b) OIDC (Keycloak) |
| Service applicatif | Où placer l'API incidents / alertes ? | (a) étendre `siem-soar` ; (b) nouveau binaire `siem-api` dans le workspace |
| IA | Langage et isolation | Service Python séparé (écosystème ML) appelé par l'API, sans accès réseau sortant par défaut |
| Persistance de la corrélation | NATS KV ou instantanés périodiques ? | NATS KV recommandé (déjà déployé) |

## 4. Ordre suggéré

> Remplacé par l'ordre des lots de [ROADMAP.md](ROADMAP.md) (phase 2), qui fait passer la qualité d'ingestion avant le plan de contrôle.

```mermaid
flowchart LR
  A[P0-4 CI] --> B[P0-3 NATS · P0-8 correctifs]
  B --> C[P0-6 sauvegardes · P0-7 alertes d'exploitation]
  C --> D[P0-2 mTLS]
  D --> E[P0-1 comptes + RBAC · P0-5 journal]
  E --> F[ADR état métier]
  F --> G[P1-1 cycle de vie des alertes]
  G --> H[P1-5 incidents · P1-7 RBA]
  H --> I[P2 IA]
  C --> J[P1-2 · P1-3 · P1-4 ingestion]
```

La CI vient en premier : elle protège toutes les modifications suivantes contre les régressions.
