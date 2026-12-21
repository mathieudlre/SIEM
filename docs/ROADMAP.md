# Roadmap

> **Statut :** validée le 2026-12-14 (décisions D1 à D6 acceptées). Lots 0 à 10 : réalisés (le lot 6 a été livré en deux parties : 6a, plan de contrôle et triage des alertes ; 6b, bascule des décisions SOAR et sauvegarde PostgreSQL) (voir [CHANGELOG.md](../CHANGELOG.md)).
> Entrées : [AUDIT.md](AUDIT.md), [FEATURE_MATRIX.md](FEATURE_MATRIX.md), [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [ADR](adr/README.md).
> Les durées sont des **estimations** pour une personne, pas des engagements.

## 1. Méthode de priorisation

Chaque lot est noté de 1 (faible) à 3 (fort) :

| Critère | Sens |
|---|---|
| **Sécurité** | Réduction du risque (constats SEC / REL) |
| **Valeur** | Apport fonctionnel pour un SOC ou pour la démonstration |
| **Complexité** | Difficulté technique (3 = difficile) |
| **Risque de régression** | Probabilité de casser l'existant (3 = élevé) |

Règles d'ordonnancement :
1. Ce qui **protège les lots suivants** passe d'abord (CI, puis durcissement).
2. À valeur égale, le lot **le moins risqué et le plus court** passe devant.
3. Un lot ne commence que si ses **dépendances** sont terminées.
4. Les lots **structurants** (✱) attendent la validation de leurs ADR.

## 2. Vue d'ensemble

| Lot | Contenu | Réf. | Sécu | Valeur | Complexité | Régression | Durée estimée | Dépend de | Type |
|---|---|---|---|---|---|---|---|---|---|
| **0** | CI et chaîne d'approvisionnement | P0-4 · ADR-0010 | 3 | 2 | 1 | 1 | 1 j | — | Rapide |
| **1** | Durcissement rapide | P0-3, P0-8, P1-12 | 2 | 1 | 1 | 2 | 1-2 j | 0 | Rapide |
| **2** | Sauvegardes et alertes d'exploitation | P0-6, P0-7 | 3 | 2 | 1 | 1 | 2 j | 0 | Rapide |
| **3** ✱ | mTLS interne | P0-2 · ADR-0007 | 3 | 1 | 2 | 2 | 3-4 j | 1 | Structurant |
| **4** ✱ | Identité, RBAC, journal d'audit chaîné | P0-1, P0-5 · ADR-0006, 0008 | 3 | 2 | 2 | 3 | 5-7 j | 3 | Structurant |
| **5** | Qualité d'ingestion | P1-2, P1-3, P1-4 · ADR-0001 | 2 | 2 | 2 | 2 | 3 j | 0 | Mixte |
| **6** ✱ | Plan de contrôle : PostgreSQL, `siem-api`, cycle de vie des alertes | P1-1, P1-9 · ADR-0004, 0005 | 2 | 3 | 3 | 2 | 8-10 j | 4, 5 | Structurant |
| **7** | Gestion des incidents | P1-5 | 1 | 3 | 2 | 1 | 6-8 j | 6 | Structurant |
| **8** | Moteur : état persistant, TI hors chemin critique, RBA, IOC enrichis | P1-6, P1-7, P1-8, P1-11 · ADR-0012 | 2 | 3 | 3 | 3 | 6-8 j | 5 | Structurant |
| **9** | Couverture ATT&CK, benchmarks, documentation | P1-10, P3-2 | 1 | 3 | 2 | 1 | 4-5 j | 6 | Mixte |
| **10** | Détections statistiques (nouveau terme, pic) | P2-1 | 1 | 2 | 2 | 2 | 3-4 j | 8 | Mixte |
| **11** ✱ | UEBA (`siem-ai`, PyOD) | P2-2 · ADR-0009 | 1 | 3 | 3 | 1 | 6-8 j | 6, 9 | Structurant |
| **12** ✱ | Assistant SOC et évaluation IA | P2-3, P2-4, P2-5 · ADR-0009 | 2 | 3 | 3 | 1 | 8-12 j | 7, 11 | Structurant |
| **13** | Cloud et avancé : Kubernetes de démonstration, Grafana, collecte de preuves, actifs, rapports | P3-3, P3-4, P4 · ADR-0011 | 1 | 2 | 3 | 1 | variable | 9 | Optionnel |

```mermaid
flowchart LR
  L0[Lot 0 CI] --> L1[Lot 1 durcissement]
  L0 --> L2[Lot 2 sauvegardes et alertes]
  L0 --> L5[Lot 5 ingestion]
  L1 --> L3[Lot 3 mTLS]
  L3 --> L4[Lot 4 RBAC et audit]
  L4 --> L6[Lot 6 PostgreSQL et siem-api]
  L5 --> L6
  L5 --> L8[Lot 8 moteur]
  L6 --> L7[Lot 7 incidents]
  L6 --> L9[Lot 9 couverture et benchmarks]
  L8 --> L10[Lot 10 statistiques]
  L6 --> L11[Lot 11 UEBA]
  L9 --> L11
  L7 --> L12[Lot 12 assistant IA]
  L11 --> L12
  L9 --> L13[Lot 13 cloud et avancé]
```

**Jalons**

| Jalon | Lots | Résultat |
|---|---|---|
| **A — Plateforme durcie** | 0 à 4 | Tous les constats P0 traités ; démontrable comme « SIEM sécurisé » |
| **B — SIEM SOC complet** | 5 à 9 | Alertes avec cycle de vie, incidents, RBA, couverture ATT&CK, premiers chiffres **mesurés** |
| **C — IA assistante** | 10 à 12 | Anomalies explicables, assistant local sûr et évalué |
| **D — Cloud** | 13 | Démonstration Kubernetes, extras |

## 3. Détail des lots

Chaque lot se termine par : tests exécutés et verts, documentation à jour, entrée `CHANGELOG.md`, message de commit proposé, bilan (fichiers, fonctionnalités, tests, limites, risques résiduels).

### Lot 0 — CI et chaîne d'approvisionnement
- **Livrables :** `.github/workflows/ci.yml` (fmt, clippy, tests, `vector test`/`validate`, `cargo deny`, gitleaks, build + Trivy) ; `deny.toml` ; `.github/dependabot.yml` ; `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` (rétrospectif, phases 0 à 7), `docs/TESTING.md`, `docs/LICENCES.md`.
- **Validation :** CI verte ; une règle sans cas de test fait échouer la CI.
- **Risque :** faux positifs de Trivy sur les images tierces → exceptions justifiées, documentées.
- **Commit proposé :** `ci: tests, lint, audit des dépendances et scan des images`

### Lot 1 — Durcissement rapide
- **Livrables :** compte NATS `nats-admin` pour `siem-init`, droits minimaux pour `vector` et `engine` ; mot de passe de l'init hors ligne de commande ; comparaison de jeton à temps constant mutualisée ; crate `base64` ; limitation de débit et taille maximale sur l'entrée de rejeu ; images de base épinglées par digest ; README cohérent pour `zeek` / `misp` ; `docs/TECHNICAL_DEBT.md` (suivi des constats DEBT-*).
- **Validation :** `check_phase7.ps1` étendu (Vector ne peut pas supprimer `EVENTS`) ; tests unitaires.
- **Risque :** liste exacte des sujets JetStream nécessaires à Vector à établir par essai.

### Lot 2 — Sauvegardes et alertes d'exploitation
- **Livrables :** volume `snapshots`, `path.repo`, dépôt enregistré par `siem-init`, politique Snapshot Management ; `scripts/backup.ps1` / `restore.ps1` ; règles Prometheus (`config/prometheus/rules/`) testées par `promtool` ; routage vers `siem-notify` ; `docs/DEPLOYMENT.md` (installation, sauvegarde, restauration, mise à jour).
- **Validation :** sauvegarde → suppression d'un index → restauration → nombre de documents identique ; `promtool test rules` en CI.

### Lot 3 ✱ — mTLS interne
- **Livrables :** certificats supplémentaires dans `certs-init` ; TLS + certificat client pour `lab-agent`, rejeu Vector, NATS ; `siemctl` avec certificat client.
- **Validation :** tests de [THREAT_MODEL §6](THREAT_MODEL.md#6-tests-de-sécurité-prévus-lab-uniquement) ; `check_phase1/3/6/7.ps1` verts.
- **Risque :** moyen (tous les services touchent NATS) → bascule service par service, avec un mode transitoire documenté.

### Lot 4 ✱ — Identité, RBAC, journal d'audit chaîné
- **Livrables :** crate `siem-auth` ; fichier d'utilisateurs Argon2id ; rôles ; quatre yeux pour `isolate_host` ; sessions par cookie ; limitation des essais ; index `siem-audit` en ajout seul + `siemctl audit verify` ; rôles OpenSearch `soc_analyst` / `soc_engineer` ; `docs/SOAR.md`.
- **Validation :** tests d'autorisation par route et par rôle ; tests de chaînage ; `check_phase6.ps1` adapté.
- **Risque :** élevé sur le parcours d'approbation → conserver une compatibilité temporaire de `siemctl` (jeton par utilisateur).

### Lot 5 — Qualité d'ingestion
- **Livrables :** `event.original` (borné), `event.hash`, `event.ingested` dans chaque VRL ; version ECS centralisée ; `Nats-Msg-Id` depuis Vector ; validation stricte dans le moteur + stream `DLQ` ; `docs/DATA_SCHEMA.md`.
- **Validation :** `vector test` par source ; rejeu double → un seul message ; événement invalide → DLQ + métrique.
- **Risque :** taille des index (brut conservé) → borne de taille et mesure avant / après.

### Lot 6 ✱ — Plan de contrôle
- **Découpage (2026-12-19) :** **6a** et **6b** réalisés. 6a (PostgreSQL, `siem-api`, `alert_state` depuis `alerts.>`, transitions et verdicts, recopie du statut, interface de tri, contrat OpenAPI, journal d'audit en base, `docs/API.md`). 6b (2026-12-20) : bascule des décisions SOAR vers `siem-api` (API de `siem-soar` réservée à `siem-api` en mTLS, page :9102 retirée), journal d'audit unique en base (faits du SOAR transmis à `siem-api`), `pg_dump` quotidien testé, resynchronisation du statut dans OpenSearch.
- **Livrables :** service `postgres` (réseau `siem-control`), migrations `sqlx` ; binaire `siem-api` (OpenAPI, RBAC, recherche bornée) ; `alert_state` alimenté depuis `alerts.>` ; transitions et verdicts ; copie du statut dans OpenSearch ; interface de triage minimale (CSP stricte, `textContent`) ; bascule des décisions SOAR vers `siem-api` ; `pg_dump` dans les sauvegardes ; `docs/API.md`.
- **Validation :** tests d'intégration sur base éphémère en CI ; test de concurrence ; contrat OpenAPI ; `check_phase6.ps1` via `siem-api`.

### Lot 7 — Gestion des incidents
- **Réalisé (2026-12-20)** : voir [INCIDENT_MANAGEMENT.md](INCIDENT_MANAGEMENT.md). Écart : le regroupement distingue le niveau qui **ouvre** un incident et celui qui le **rejoint** (alertes de contexte), constaté nécessaire sur le scénario bruteforce (alerte « bruteforce » en `medium`).
- **Livrables :** incidents, rattachement d'alertes (manuel et règles de regroupement), timeline, commentaires, tâches, preuves hachées, rapport Markdown ; MTTR calculable ; `docs/INCIDENT_MANAGEMENT.md`.
- **Validation :** scénario bruteforce → un incident regroupant ses alertes ; transitions interdites refusées.

### Lot 8 — Moteur
- **Réalisé (2026-12-20)** : voir [CORRELATION_ENGINE.md](CORRELATION_ENGINE.md) et [RISK_ENGINE.md](RISK_ENGINE.md). Écarts : la RBA exige une diversité de règles (`min_distinct_rules`), sans quoi chaque bruteforce produisait une alerte RBA ; les groupes de `siem-notify` ne sont pas encore persistés (DEBT-22).
- **Livrables :** état de corrélation et de regroupement dans NATS KV ; rechargement à chaud des règles ; budget de temps pour la TI externe ; risque cumulé par entité avec décroissance et alerte RBA ; `valid_until` et décroissance de confiance des IOC, domaines et hachés ; `docs/CORRELATION_ENGINE.md`, `docs/RISK_ENGINE.md`.
- **Validation :** redémarrage pendant un bruteforce → alerte quand même ; fournisseur TI lent simulé → latence bornée ; scénario d'alertes faibles cumulées → alerte RBA.
- **Risque :** élevé (cœur de détection) → tous les scénarios existants doivent rester verts, nouveaux scénarios ajoutés avant le code.

### Lot 9 — Couverture, mesures, documentation
- **Réalisé (2026-12-20)** : voir [COVERAGE.md](COVERAGE.md), [BENCHMARKS.md](BENCHMARKS.md), [DETECTION_ENGINE.md](DETECTION_ENGINE.md). Écart : la couverture est publiée sous forme de fichier généré et de couche ATT&CK Navigator plutôt que d'un dashboard OpenSearch (donnée statique, versionnée avec les règles).
- **Livrables :** `siemctl coverage` + dashboard ; exploitation du `status` Sigma ; `siemctl bench` et `bench evaluate` ([BENCHMARKS.md](BENCHMARKS.md)) ; **premiers résultats mesurés** ; masquage optionnel de champs dans les notifications ; README allégé (renvois vers `docs/`) ; `docs/DETECTION_ENGINE.md`.
- **Validation :** rapports reproductibles (même graine → mêmes chiffres de qualité).

### Lot 10 — Détections statistiques
- **Réalisé (2026-12-20)** : voir [DETECTION_ENGINE.md](DETECTION_ENGINE.md) §4 et §5. Mesuré avec `siemctl bench evaluate` (même graine qu'au lot 9) : 0 alerte sur le bruit bénin au lieu de 55, précision 39,6 % → 100 %, rappel 100 %. Écart : les règles statistiques s'appuient sur une règle Sigma d'entrée (comme les corrélations) plutôt que sur un filtre propre, pour réutiliser la logique de détection testée.
- **Livrables :** types « nouveau terme » et « pic » dans le moteur (configuration YAML, tests positifs et négatifs comme pour Sigma).
- **Validation :** précision et rappel mesurés sur le jeu étiqueté, comparés au lot 9.

### Lot 11 ✱ — UEBA
- **Réalisé (2026-12-20)** : voir [AI_ENGINE.md](AI_ENGINE.md). Évaluation synthétique (graine 42) : ECOD précision 94,7 %, rappel 75,0 %, taux de faux positifs 0,2 % ; Isolation Forest nettement moins bon. Écarts : agrégats lus dans OpenSearch par un compte en lecture seule (pas par `siem-api`), signaux publiés comme événements et transformés en alertes par une règle Sigma (ADR-0009, « Mise en œuvre »). Restent : groupe de pairs (DEBT-24), autres entités et mesure sur données réelles (DEBT-25).
- **Livrables :** service Python `siem-ai` (profil `ai`, réseau interne), agrégats par entité, ECOD / Isolation Forest, alertes `low` expliquées, modèles versionnés, métriques d'évaluation ; `docs/AI_ENGINE.md` (partie UEBA).
- **Validation :** jeu étiqueté avec comportements anormaux injectés ; taux de faux positifs mesuré et publié.

### Lot 12 ✱ — Assistant SOC
- **Réalisé (lots 12a et 12b, 2026-12-20 et 2026-12-21)** : résumés d’alertes et d’incidents par un modèle local, garde-fous (schéma, citations, ancrage), quotas, table `ai_analysis`, audit, évaluation face à l’injection de prompt (§8 à §13) ; priorisation par les verdicts, recherche en langage naturel par plan vérifié, fournisseur distant optionnel pseudonymisé (§14 à §16 de [AI_ENGINE.md](AI_ENGINE.md)). Écart : la suite d’évaluation contre le modèle réel ne tourne pas en CI (elle exige le modèle, environ 30 min sur CPU) ; seules ses vérifications scriptées y tournent.
- **Livrables :** Ollama local (profil `ai`) ; résumé d'alerte et d'incident, explication du score, recherche en langage naturel traduite en **outils paramétrés** ; sorties JSON validées et citations vérifiées ; quotas ; table `ai_analysis` ; fournisseur distant optionnel avec pseudonymisation ; suite d'évaluation (scénarios + injections de prompt) en CI ; priorisation assistée à partir des verdicts.
- **Validation :** tests d'injection (aucune action, aucune modification) ; taux de citations valides ; latence et coût mesurés.

### Lot 13 — Cloud et avancé (optionnel)
- Manifestes Kubernetes / Helm de démonstration du socle ; SBOM publiées ; Grafana provisionné ; action « collecte de preuves » ; inventaire d'actifs ; rapports personnalisables ; import STIX/TAXII si une source réelle existe.
- **Réalisé (lots 13a et 13b, 2026-12-21)** : Grafana provisionné (profil `observability`), SBOM CycloneDX en artefacts de CI, manifestes Kustomize durcis de la couche applicative (voir [deploy/kubernetes/](../deploy/kubernetes/README.md) et ADR-0011). **Lot 13b** : inventaire d’actifs versionné et criticité dans la priorisation, rapport SOC périodique (JSON ou Markdown). **Non retenus** : import STIX/TAXII (aucune source réelle disponible, condition de la roadmap) ; action « collecte de preuves » sur l'agent (exécution de commandes sur un hôte : risque élevé pour un lot optionnel, à reprendre avec une liste fermée de collectes en lecture seule).

### Lot 14 — Interface SOC (ajouté le 2026-12-21)
- **Réalisé** : refonte visuelle de l'interface de `siem-api` (navigation, indicateurs, détail, recherche, actifs et rapports, thèmes, écrans étroits), sans ressource externe ni relâchement de la CSP ; `GET /api/alerts/counts` pour des indicateurs exacts.
- **Validation :** vérification dans un navigateur (vues, thèmes, mobile, aucune erreur de CSP) ; tests de `siem-api` et contrôles du lab inchangés.

### Lot 15 — Vue « En direct » (ajouté le 2026-12-21)
- **Réalisé** : vue d'activité en quasi temps réel (interrogation bornée toutes les 5 s, `GET /api/live`), demandée pendant les tests du 2026-12-21.
- **Validation :** tests unitaires de la mise en forme et des bornes ; `check_api.ps1` ; bruteforce SSH réel depuis `attacker` suivi dans le navigateur (alertes, événements, bandeau d'incident, liens vers le détail).

## 4. Améliorations rapides vs structurantes

- **Rapides, faible risque :** lots 0, 1, 2 (et une partie du lot 5 : `Nats-Msg-Id`). Elles peuvent commencer dès ta validation de ce plan.
- **Structurantes (✱) :** lots 3, 4, 6, 7, 8, 11, 12. Chacune attend la validation explicite de son ADR.

## 5. Plan de documentation

La liste demandée est adaptée à l'existant pour éviter les doublons.

| Document | État | Lot |
|---|---|---|
| `README.md` | Existe (très complet) | Allégé au lot 9, renvois vers `docs/` |
| `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` | À créer | 0 |
| `docs/AUDIT.md`, `REPOSITORY_ANALYSIS.md`, `FEATURE_MATRIX.md` | **Fait** (phase 1) | — |
| `docs/ARCHITECTURE.md`, `ROADMAP.md`, `THREAT_MODEL.md`, `BENCHMARKS.md`, `adr/` | **Fait** (phase 2) | Mis à jour à chaque lot |
| `docs/TECHNICAL_DEBT.md` | Contenu dans AUDIT §5.5 | Fichier de suivi au lot 1 |
| `docs/TESTING.md`, `docs/LICENCES.md` | À créer | 0 |
| `docs/DEPLOYMENT.md` | À créer | 2 |
| `docs/SOAR.md` | Dans le README | 4 |
| `docs/DATA_SCHEMA.md` | À créer | 5 |
| `docs/API.md` | À créer (avec OpenAPI) | 6 |
| `docs/INCIDENT_MANAGEMENT.md` | À créer | 7 |
| `docs/CORRELATION_ENGINE.md`, `docs/RISK_ENGINE.md` | Dans le README | 8 |
| `docs/DETECTION_ENGINE.md` | Dans le README | 9 |
| `docs/AI_ENGINE.md` | À créer | 11-12 |
| `LEARNING.md` | Existe | Complété au fil des lots |

## 6. Décisions attendues

Avant les lots structurants, ces choix sont à valider (détails dans les ADR) :

| # | Question | Recommandation | ADR |
|---|---|---|---|
| D1 | Où stocker l'état mutable (alertes, incidents) ? | PostgreSQL | 0004 |
| D2 | Nouveau service `siem-api` comme point d'entrée humain unique ? | Oui | 0005 |
| D3 | Authentification : comptes locaux Argon2id ou OIDC ? | Comptes locaux, OIDC plus tard en option | 0006 |
| D4 | IA dans un service Python séparé, Ollama local par défaut ? | Oui ; la RAM nécessaire sera mesurée sur ton poste avant d'activer le profil `ai` | 0009 |
| D5 | Kubernetes : démonstration seulement ? | Oui | 0011 |
| D6 | Autorisation de tester l'usurpation ARP **dans le lab** (conteneur `attacker` → `victim-linux`) pour confirmer SEC-02 ? | Oui, lab uniquement | 0007 |
