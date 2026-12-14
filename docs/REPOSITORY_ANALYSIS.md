# Analyse des dépôts de référence

> **Date de vérification :** 2026-12-14, via l'API GitHub (`gh api repos/<dépôt>`).
> « Dernière activité » = date du dernier push sur le dépôt. « ★ » = nombre d'étoiles à cette date.
> Les chemins de fichiers cités ont été vérifiés un par un (`gh api repos/<dépôt>/contents/<chemin>`).

## Règles d'usage retenues

1. **On s'inspire, on ne copie pas.** Aucun code de ces dépôts n'est repris tel quel.
2. **Licences copyleft (GPL, AGPL, SSPL, ELv2, BSL)** : idées et formats ouverts seulement, jamais de code. Le projet est sous MIT (`engine/Cargo.toml`).
3. **Contenu de détection** : les règles SigmaHQ sont sous **DRL 1.1** (attribution obligatoire, déjà conservée dans le dépôt) ; les règles Elastic sont sous **Elastic License 2.0** (ne pas les importer).
4. **ATT&CK** : licence MITRE (reproduction autorisée avec la mention de copyright) — respectée : le champ `attribution` de `rules/attack/enterprise-attack.json` reproduit la mention de MITRE **[V, lot 0]**.
5. **Fonctionnalité annoncée ≠ fonctionnalité vérifiée.** Pour les petits dépôts « AI SOC », seule la structure a été examinée ; aucune affirmation de leur README n'est reprise comme fait.

## 1. Tableau de disponibilité

| Dépôt | Disponible | Licence (SPDX ou lecture du fichier) | Archivé | Dernière activité | ★ | Maturité (appréciation) |
|---|---|---|---|---|---|---|
| [TonyPhipps/SIEM](https://github.com/TonyPhipps/SIEM) | Oui | GPL-3.0 | Non | 2026-10-27 | 740 | Référence documentaire (cas d'usage, pas un logiciel) |
| [kpulik/autosiem](https://github.com/kpulik/autosiem) | Oui | **Aucune licence** (tous droits réservés) | Non | 2026-11-19 | 0 | MVP Python, 68 commits, créé 2026-08 |
| [wazuh/wazuh](https://github.com/wazuh/wazuh) | Oui | GPL-2.0 / AGPL-3.0 (moteur) | Non | 2026-12-14 | 18 216 | Très mature |
| [d3vhex/Sentora](https://github.com/d3vhex/Sentora) | Oui | AGPL-3.0 | Non | 2026-12-08 | 12 | Jeune (créé 2026-06), CI + Trivy présents |
| [ooandychen/aisoc](https://github.com/ooandychen/aisoc) | Oui | MIT déclaré, **mais fork** de [beenuar/AiSOC](https://github.com/beenuar/AiSOC) qui est **AGPL-3.0** | Non | 2026-07-20 | 0 | **Licence ambiguë** : se référer à l'amont |
| [Security-Onion-Solutions/securityonion](https://github.com/Security-Onion-Solutions/securityonion) | Oui | Elastic License 2.0 | Non | 2026-12-14 | 5 057 | Très mature |
| [Graylog2/graylog2-server](https://github.com/Graylog2/graylog2-server) | Oui | SSPL 1.0 | Non | 2026-12-14 | 8 197 | Très mature |
| [vectordotdev/vector](https://github.com/vectordotdev/vector) | Oui | MPL-2.0 | Non | 2026-12-14 | 23 118 | Très mature (déjà utilisé) |
| [fluent/fluent-bit](https://github.com/fluent/fluent-bit) | Oui | Apache-2.0 | Non | 2026-12-14 | 8 243 | Très mature |
| [open-telemetry/opentelemetry-collector](https://github.com/open-telemetry/opentelemetry-collector) | Oui | Apache-2.0 | Non | 2026-12-14 | 7 874 | Très mature |
| [ocsf/ocsf-schema](https://github.com/ocsf/ocsf-schema) | Oui | Apache-2.0 | Non | 2026-12-14 | 926 | Standard actif |
| [elastic/ecs](https://github.com/elastic/ecs) | Oui | Apache-2.0 | Non | 2026-12-14 | 1 128 | Standard actif (déjà utilisé) |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | Oui | Règles : DRL 1.1 ; spécification : domaine public | Non | 2026-12-14 | 11 710 | Référence |
| [SigmaHQ/pySigma](https://github.com/SigmaHQ/pySigma) | Oui | LGPL-2.1 | Non | 2026-12-10 | 623 | Mature |
| [elastic/detection-rules](https://github.com/elastic/detection-rules) | Oui | Elastic License 2.0 | Non | 2026-12-14 | 3 045 | Mature |
| [jertel/elastalert2](https://github.com/jertel/elastalert2) | Oui | Apache-2.0 | Non | 2026-12-11 | 1 142 | Mature |
| [opensearch-project/security-analytics](https://github.com/opensearch-project/security-analytics) | Oui | Apache-2.0 | Non | 2026-12-07 | 121 | Mature (plugin officiel) |
| [opensearch-project/alerting](https://github.com/opensearch-project/alerting) | Oui | Apache-2.0 | Non | 2026-12-11 | 83 | Mature (plugin officiel) |
| [falcosecurity/falco](https://github.com/falcosecurity/falco) | Oui | Apache-2.0 | Non | 2026-12-14 | 9 694 | Très mature (CNCF) |
| [Yamato-Security/hayabusa](https://github.com/Yamato-Security/hayabusa) | Oui | GPL-3.0 (outil) | Non | 2026-12-14 | 3 565 | Mature |
| [zeek/zeek](https://github.com/zeek/zeek) | Oui | BSD (fichier `COPYING`) | Non | 2026-12-14 | 8 365 | Très mature |
| [OISF/suricata](https://github.com/OISF/suricata) | Oui | GPL-2.0 | Non | 2026-12-13 | 7 023 | Très mature (déjà utilisé) |
| [Velocidex/velociraptor](https://github.com/Velocidex/velociraptor) | Oui | AGPL-3.0 | Non | 2026-12-14 | 4 619 | Très mature |
| [OpenCTI-Platform/opencti](https://github.com/OpenCTI-Platform/opencti) | Oui | Apache-2.0 (Community) / propriétaire (Enterprise) | Non | 2026-12-14 | 10 622 | Très mature |
| [MISP/MISP](https://github.com/MISP/MISP) | Oui | AGPL-3.0 | Non | 2026-12-14 | 6 781 | Très mature (déjà intégré en option) |
| [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | Oui | Licence ATT&CK de MITRE | Non | 2026-11-05 | 758 | Source officielle (déjà utilisée) |
| [yzhao062/pyod](https://github.com/yzhao062/pyod) | Oui | BSD-2-Clause | Non | 2026-11-22 | 10 125 | Mature |
| [scikit-learn/scikit-learn](https://github.com/scikit-learn/scikit-learn) | Oui | BSD-3-Clause | Non | 2026-12-14 | 68 511 | Très mature |
| [ollama/ollama](https://github.com/ollama/ollama) | Oui | MIT | Non | 2026-12-14 | 190 176 | Très mature |
| [dfir-iris/iris-web](https://github.com/dfir-iris/iris-web) | Oui | LGPL-3.0 | Non | 2026-12-11 | 1 671 | Mature |
| [Shuffle/Shuffle](https://github.com/Shuffle/Shuffle) | Oui | AGPL-3.0 | Non | 2026-12-09 | 2 517 | Mature |
| strangebee/cortex | **Non (404)** | — | — | — | — | L'URL fournie n'existe pas ; le dépôt public est [TheHive-Project/Cortex](https://github.com/TheHive-Project/Cortex) : AGPL-3.0, 2026-10-20, 1 658 ★ |
| [opensearch-project/OpenSearch](https://github.com/opensearch-project/OpenSearch) | Oui | Apache-2.0 | Non | 2026-12-14 | 14 149 | Très mature (déjà utilisé) |
| [ClickHouse/ClickHouse](https://github.com/ClickHouse/ClickHouse) | Oui | Apache-2.0 | Non | 2026-12-14 | 51 522 | Très mature |
| [postgres/postgres](https://github.com/postgres/postgres) | Oui | Licence PostgreSQL (fichier `COPYRIGHT`) | Non | 2026-12-14 | 23 197 | Très mature |
| [wazuh/wazuh-dashboard](https://github.com/wazuh/wazuh-dashboard) | Oui | Apache-2.0 | Non | 2026-12-14 | 71 | Mature |
| [opensearch-project/security-analytics-dashboards-plugin](https://github.com/opensearch-project/security-analytics-dashboards-plugin) | Oui | Apache-2.0 | Non | 2026-12-11 | 18 | Plugin officiel |
| [grafana/grafana](https://github.com/grafana/grafana) | Oui | AGPL-3.0 | Non | 2026-12-14 | 78 552 | Très mature |
| [prometheus/prometheus](https://github.com/prometheus/prometheus) | Oui | Apache-2.0 | Non | 2026-12-14 | 68 388 | Très mature (déjà utilisé) |
| [wazuh/wazuh-docker](https://github.com/wazuh/wazuh-docker) | Oui | GPL-2.0 (en-tête Wazuh) | Non | 2026-12-14 | 1 221 | Mature |
| [wazuh/wazuh-kubernetes](https://github.com/wazuh/wazuh-kubernetes) | Oui | GPL-2.0 | Non | 2026-12-11 | 415 | Mature |
| [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | Oui | Apache-2.0 | Non | 2026-12-10 | 128 902 | Très mature |
| [hashicorp/terraform](https://github.com/hashicorp/terraform) | Oui | **BSL 1.1** (non open source au sens OSI) | Non | 2026-12-14 | 50 490 | Très mature — alternative open source : OpenTofu |
| [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | Oui | Apache-2.0 | Non | 2026-12-14 | 40 217 | Très mature |
| [argoproj/argo-cd](https://github.com/argoproj/argo-cd) | Oui | Apache-2.0 | Non | 2026-12-14 | 24 815 | Très mature |
| [getsops/sops](https://github.com/getsops/sops) | Oui | MPL-2.0 | Non | 2026-12-14 | 24 043 | Très mature |
| [timescale/rsigma](https://github.com/timescale/rsigma) *(dépendance actuelle)* | Oui | MIT | Non | 2026-12-13 | 206 | Actif, API en 0.x (version épinglée : bon choix) |

---

## 2. Enseignements par domaine

Pour chaque domaine : ce que font les références, ce que le projet fait déjà, et ce qu'on retient. Les liens pointent vers des chemins dont l'existence a été vérifiée.

### 2.1 Architecture SIEM

| Référence | Bonne pratique observée | Ce que le projet fait | À retenir |
|---|---|---|---|
| Wazuh, Security Onion ([`salt/`](https://github.com/Security-Onion-Solutions/securityonion/tree/HEAD/salt)) | Déploiement entièrement décrit en configuration, rôles de nœuds séparés (manager, search, sensor) | Compose unique, rôles par service | Garder Compose ; documenter un profil « distribué » sans l'implémenter (YAGNI) |
| Graylog | Séparation entrée → traitement → stockage avec un journal disque intermédiaire | Vector (buffer disque) → NATS JetStream | **Déjà conforme** |
| kpulik/autosiem ([ADR 0001](https://github.com/kpulik/autosiem/blob/HEAD/docs/adr/0001-postgres-control-plane.md), [`docs/security-review.md`](https://github.com/kpulik/autosiem/blob/HEAD/docs/security-review.md)) | ADR, revue de sécurité écrite, plan de contrôle PostgreSQL séparé du stockage d'événements | Pas d'ADR, pas de base relationnelle | **Idée** : séparer données d'événements (OpenSearch) et état métier (incidents, utilisateurs, décisions). **Pas de code** : aucune licence |
| beenuar/AiSOC (amont de `ooandychen/aisoc`) | Dizaines de workflows CI (CodeQL, Scorecard, tests RBAC inter-tenant, régression visuelle) | Aucune CI | Retenir un **socle minimal** de CI, pas la quantité |
| d3vhex/Sentora ([`.github/workflows/trivy.yml`](https://github.com/d3vhex/Sentora/blob/HEAD/.github/workflows/trivy.yml)) | Scan Trivy en CI, IA locale via Ollama par défaut (« les logs ne sortent pas ») | — | Principe « local d'abord » pour l'IA |

**Erreurs de conception à éviter** (observées dans les projets « AI SOC » jeunes) : README qui annonce plus que le code ne fait, IA présentée comme moteur de détection, licences ambiguës (fork MIT d'un projet AGPL).

### 2.2 Collecte et ingestion

| Référence | Bonne pratique | Projet | À retenir |
|---|---|---|---|
| Vector ([sink NATS : `src/sinks/nats/config.rs`](https://github.com/vectordotdev/vector/tree/HEAD/src/sinks/nats)) | Buffers disque, `when_full: block`, **en-tête `Nats-Msg-Id` configurable** (`jetstream.headers.message_id`) | Buffers disque **[V]**, pas d'ID de message **[V]** | Ajouter un `message_id` = empreinte de l'événement (déduplication JetStream) |
| OpenTelemetry Collector ([`exporter/exporterhelper`](https://github.com/open-telemetry/opentelemetry-collector/tree/HEAD/exporter/exporterhelper)) | File persistante, nouvelles tentatives avec backoff, limites de mémoire | Équivalent côté Vector | Pas de changement d'outil |
| Fluent Bit ([`plugins/filter_throttle`](https://github.com/fluent/fluent-bit/tree/HEAD/plugins/filter_throttle)) | Limitation de débit par source | Aucune limitation par source | Ajouter un `throttle` Vector sur l'entrée HTTP de rejeu (anti-inondation) |

### 2.3 Normalisation

| Référence | Bonne pratique | Projet | À retenir |
|---|---|---|---|
| ECS ([`generated/ecs/ecs_flat.yml`](https://github.com/elastic/ecs/blob/HEAD/generated/ecs/ecs_flat.yml)) | Champs `event.original`, `event.hash`, `event.ingested`, `ecs.version` | `ecs.version` en dur **[V]**, pas d'`event.original` **[V]** | Conserver le brut, ajouter une validation de schéma générée depuis `ecs_flat.yml` |
| OCSF ([`dictionary.json`](https://github.com/ocsf/ocsf-schema/blob/HEAD/dictionary.json), [`events/`](https://github.com/ocsf/ocsf-schema/tree/HEAD/events)) | Classes d'événements versionnées, dictionnaire unique | ECS choisi et justifié (`LEARNING.md`) | Rester en ECS ; éventuel export OCSF plus tard |

### 2.4 Détection et corrélation

| Référence | Bonne pratique | Projet | À retenir |
|---|---|---|---|
| SigmaHQ ([`tests/`](https://github.com/SigmaHQ/sigma/tree/HEAD/tests)) | Validation automatique de toutes les règles en CI | Tests match/nomatch obligatoires **[V]** | **Déjà au niveau** ; ajouter la CI |
| [Spécification des corrélations Sigma](https://github.com/SigmaHQ/sigma-specification/blob/HEAD/specification/sigma-correlation-rules-specification.md) | event_count, value_count, temporal, temporal_ordered, value_sum… | 4 types sur 5+ **[V]** | `value_sum` / `value_avg` si besoin réel |
| pySigma ([`sigma/processing/pipeline.py`](https://github.com/SigmaHQ/pySigma/blob/HEAD/sigma/processing/pipeline.py)) | Pipelines de mapping versionnés | Format pySigma réutilisé via rsigma **[V]** | Conforme |
| elastic/detection-rules ([`detection_rules/rule_validators.py`](https://github.com/elastic/detection-rules/blob/HEAD/detection_rules/rule_validators.py), [`docs-dev/`](https://github.com/elastic/detection-rules/tree/HEAD/docs-dev)) | Validation de schéma des métadonnées, cycle de vie (`maturity: development / production / deprecated`), dates de mise à jour | `status` Sigma présent mais non exploité **[H]** | Exploiter `status` (ne pas alerter sur `experimental`, ou alerter en `low`), rapport de couverture ATT&CK |
| ElastAlert 2 ([`elastalert/ruletypes.py`](https://github.com/jertel/elastalert2/blob/HEAD/elastalert/ruletypes.py)) | Types : fréquence, pic (spike), changement, nouveau terme, cardinalité | event_count et value_count **[V]** | **Nouveau terme** et **pic** : bons candidats pour une détection statistique simple avant toute IA |
| OpenSearch Security Analytics ([`correlation/`](https://github.com/opensearch-project/security-analytics/tree/HEAD/src/main/java/org/opensearch/securityanalytics/correlation)) | Corrélation multi-sources par graphe | Corrélation par entité **[V]** | Pas d'adoption : redondant avec le moteur maison |
| Falco ([`rules/falco_rules.yaml`](https://github.com/falcosecurity/rules/blob/HEAD/rules/falco_rules.yaml)), Hayabusa ([`hayabusa-rules`](https://github.com/Yamato-Security/hayabusa-rules/tree/HEAD/hayabusa)) | Macros et listes réutilisables, niveaux et statut par règle | — | Réutiliser l'idée de **listes d'exceptions versionnées** pour réduire les faux positifs |

### 2.5 Réseau et endpoint

| Référence | Bonne pratique | Projet | À retenir |
|---|---|---|---|
| Suricata ([`etc/schema.json`](https://github.com/OISF/suricata/blob/HEAD/etc/schema.json)) | Schéma JSON d'EVE | EVE normalisé **[V]** | Tester la normalisation contre ce schéma |
| Zeek ([`scripts/base/protocols/dns/main.zeek`](https://github.com/zeek/zeek/blob/HEAD/scripts/base/protocols/dns/main.zeek)) | Logs DNS/HTTP/TLS riches | Profil `zeek` mentionné dans le README, **aucun fichier Zeek versionné** **[V]** | Soit l'implémenter, soit retirer la mention |
| Velociraptor ([`artifacts/definitions`](https://github.com/Velocidex/velociraptor/tree/HEAD/artifacts/definitions)) | Collecte forensique par « artefacts » déclaratifs | `lab-agent` limité à la réponse | Idée : action SOAR « collecter des preuves » (lecture seule) |

### 2.6 Threat intelligence

| Référence | Bonne pratique | Projet | À retenir |
|---|---|---|---|
| MISP ([`app/Model/`](https://github.com/MISP/MISP/tree/HEAD/app/Model) : `DecayingModel.php`, `Warninglist.php`) | **Décroissance** de la confiance dans le temps ; **listes d'avertissement** (IP connues bénignes) | Confiance fixe, pas d'expiration **[V]** | Ajouter `valid_until` et une décroissance simple aux IOC locaux |
| OpenCTI ([schéma GraphQL](https://github.com/OpenCTI-Platform/opencti/tree/HEAD/opencti-platform/opencti-graphql/src/schema)) | STIX 2.1, relations entre objets | — | Import STIX/TAXII seulement si une source réelle le justifie |
| attack-stix-data ([`enterprise-attack.json`](https://github.com/mitre-attack/attack-stix-data/blob/HEAD/enterprise-attack/enterprise-attack.json), [`USAGE.md`](https://github.com/mitre-attack/attack-stix-data/blob/HEAD/USAGE.md)) | Gestion des révocations et dépréciations | Déjà gérées **[V]** | Conforme |

### 2.7 Intelligence artificielle

| Référence | Bonne pratique | Projet | À retenir |
|---|---|---|---|
| PyOD ([`pyod/models/ecod.py`](https://github.com/yzhao062/pyod/blob/HEAD/pyod/models/ecod.py), [`iforest.py`](https://github.com/yzhao062/pyod/blob/HEAD/pyod/models/iforest.py)) | Détecteurs non supervisés sans hyperparamètre lourd (ECOD), scores explicables par dimension | Aucune IA **[V]** | ECOD / Isolation Forest sur des **agrégats par entité** (UEBA), hors ligne, en Python, dans un service séparé |
| scikit-learn ([`sklearn/ensemble/_iforest.py`](https://github.com/scikit-learn/scikit-learn/blob/HEAD/sklearn/ensemble/_iforest.py)) | Modèle de référence pour les anomalies | — | Base de comparaison |
| Ollama ([`docs/api.md`](https://github.com/ollama/ollama/blob/HEAD/docs/api.md)) | API HTTP locale, sorties JSON structurées | — | Fournisseur LLM **local par défaut** de l'assistant |
| autosiem ([`evals/system_one/scenarios.json`](https://github.com/kpulik/autosiem/blob/HEAD/evals/system_one/scenarios.json)) | **Évaluation par scénarios** de l'analyste IA | — | Idée à reprendre : jeu de scénarios d'évaluation versionné pour l'assistant |
| Sentora, AiSOC | Journalisation pas à pas des prompts et appels d'outils | — | Traçabilité obligatoire de chaque réponse IA |

### 2.8 Incidents et SOAR

| Référence | Bonne pratique | Projet | À retenir |
|---|---|---|---|
| DFIR-IRIS ([`iris-backend/`](https://github.com/dfir-iris/iris-web/tree/HEAD/iris-backend)) | Cas, timeline, preuves (avec hachés), IOC, tâches, assignation, rapports | Rien **[V]** | Modèle de données des incidents (à concevoir, pas à copier) |
| Shuffle ([`backend/go-app`](https://github.com/Shuffle/Shuffle/tree/HEAD/backend/go-app)), Cortex ([`app/`](https://github.com/TheHive-Project/Cortex/tree/HEAD/app)) | Analyseurs / répondeurs découplés, exécution isolée | Agent séparé, sans shell **[V]** | **Déjà le bon principe** ; ajouter des actions de lecture (collecte) |

### 2.9 Stockage et recherche

| Référence | Constat | À retenir |
|---|---|---|
| OpenSearch | Snapshot Management, ISM, rôles fins | Activer **SM** pour les sauvegardes (REL-01) |
| PostgreSQL | Transactions, contraintes, migrations | Candidat pour l'état métier (incidents, utilisateurs, décisions), **à trancher par ADR** : alternative = index OpenSearch dédiés (moins de briques) |
| ClickHouse | Très performant en analytique colonne | **Non justifié** au volume du lab |

### 2.10 Dashboards et observabilité

| Référence | Constat | À retenir |
|---|---|---|
| Wazuh Dashboard, Security Analytics Dashboards | Plugins OpenSearch Dashboards | Rester sur OpenSearch Dashboards pour l'exploration |
| Prometheus ([`documentation/examples`](https://github.com/prometheus/prometheus/tree/HEAD/documentation/examples)) | Règles d'alerte versionnées | Ajouter des règles (REL-02) |
| Grafana (AGPL) | Dashboards de métriques | Optionnel : une seule vue « santé de la plateforme » provisionnée en fichiers |

### 2.11 Cloud et DevSecOps

| Référence | Constat | À retenir |
|---|---|---|
| wazuh-docker ([`single-node/docker-compose.yml`](https://github.com/wazuh/wazuh-docker/blob/HEAD/single-node/docker-compose.yml)) | Profils single-node / multi-node | Le Compose actuel est déjà plus durci |
| wazuh-kubernetes ([`wazuh/`](https://github.com/wazuh/wazuh-kubernetes/tree/HEAD/wazuh)) | Manifestes K8s | Kubernetes **optionnel**, en démonstration seulement |
| Trivy ([`trivy-action`](https://github.com/aquasecurity/trivy-action/blob/HEAD/action.yaml)) | Scan d'images et de dépendances en CI | À ajouter (P0) |
| SOPS ([`README.rst`](https://github.com/getsops/sops/blob/HEAD/README.rst)) | Secrets chiffrés versionnables | Utile seulement si on versionne des secrets d'environnement ; aujourd'hui `init_env.ps1` suffit |
| Terraform (BSL) | — | Préférer **OpenTofu** si de l'IaC devient nécessaire |
| Argo CD | GitOps | Hors périmètre d'un lab Compose |
