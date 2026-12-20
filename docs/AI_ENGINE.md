# Moteur IA

L'IA **assiste** les analystes ; elle ne remplace pas le moteur déterministe (ADR-0009). Ce document couvre l'**UEBA** (lot 11). L'assistant SOC (lot 12) y sera ajouté.

Principe directeur : **l'IA produit des signaux, le moteur déterministe décide**. `siem-ai` ne crée ni alerte, ni incident, ni action : il publie des événements que des règles Sigma versionnées et testées transforment, ou non, en alertes.

## 1. Vue d'ensemble

```mermaid
flowchart LR
  OS[(OpenSearch<br/>siem-events-*)] -->|agrégats horaires<br/>compte siem-ai, lecture seule| AI[siem-ai<br/>PyOD ECOD]
  AI -->|modèle versionné| VOL[(volume ai-models)]
  AI -->|événement ueba.anomaly<br/>sujet events.ueba seul| NATS[(NATS EVENTS)]
  NATS --> ENG[siem-engine]
  ENG -->|règle Sigma<br/>ueba_behavior_anomaly| AL[alerte low<br/>T1078]
```

| Élément | Où |
|---|---|
| Service | `ai/` (Python 3.12, image `siem-lab/ai:dev`), profil Compose `ai` |
| Règle | [`rules/sigma/ueba/ueba_behavior_anomaly.yml`](../rules/sigma/ueba/ueba_behavior_anomaly.yml), cas de test dans `tests/detection/ueba_behavior_anomaly/` |
| Contrôle sur le lab | [`scripts/check_ai.ps1`](../scripts/check_ai.ps1) |
| Évaluation datée | [`benchmarks/results/2026-12-20-ad7ce8d-ueba/`](../benchmarks/results/2026-12-20-ad7ce8d-ueba/) |

Démarrage : `docker compose --profile ai up -d` (après `./scripts/init_env.ps1`, qui crée `OPENSEARCH_AI_PASSWORD` et `NATS_AI_PASSWORD`).

## 2. Données : agrégats horaires par compte

Toutes les heures (`UEBA_INTERVAL_SECS`), `siem-ai` demande à OpenSearch **une seule agrégation** sur les événements `event.category: authentication` : histogramme d'une heure, puis par `user.name` (500 comptes au plus), avec 20 s de délai maximal. Il ne lit **aucun document brut** : ni message, ni ligne de commande, ni `event.original`. Le texte contrôlé par un attaquant n'atteint donc pas le modèle, seulement des nombres et des noms de compte.

| Dimension | Définition |
|---|---|
| `success` | connexions réussies dans l'heure |
| `failure` | échecs dans l'heure |
| `src_ips` | adresses sources distinctes |
| `hosts` | hôtes distincts |
| `hour_rarity` | 1 − part de l'activité du compte à cette heure de la journée (0,5 si inconnue) |

Une heure de moins de `UEBA_MIN_EVENTS` (3) authentifications n'est pas notée : trop peu de données pour juger.

## 3. Modèle

- **Référence** : les `UEBA_BASELINE_DAYS` (7) jours précédents ; au moins 30 heures exigées, sinon pas de notation.
- **Algorithme** : [ECOD](https://github.com/yzhao062/pyod) de PyOD (BSD-2), par défaut. ECOD est sans paramètre, déterministe et s'explique dimension par dimension (probabilités de queue empiriques). Isolation Forest (scikit-learn) reste disponible (`UEBA_MODEL=iforest`) mais il est nettement moins bon ici (§5).
- **Seuil** : quantile `1 − UEBA_CONTAMINATION` (0,995) des scores de la référence.
- **Versions** : chaque passe enregistre le modèle (`joblib`) et ses métadonnées (JSON : algorithme, seuil, dimensions, empreinte des données) dans le volume `ai-models` ; les 10 derniers sont conservés. La version `ecod-<horodatage>-<empreinte>` figure dans chaque signal.

### Explication

Pour chaque dimension : `−log(p)` (p = part de la référence au moins aussi élevée) plus l'excès au-delà du 95ᵉ centile, rapporté à l'écart interquartile. Les contributions sont normalisées (somme 1). Le signal donne aussi, par dimension, la médiane et le 95ᵉ centile de la référence. Exemple réel du lab (compte de test) :

> Comportement inhabituel du compte ueba-test entre 03:00 et 04:00 UTC : 15 connexions réussies (habituel : 2, 95 % ≤ 3) ; 6 adresses sources distinctes (habituel : 1, 95 % ≤ 1)

## 4. Du signal à l'alerte

Le signal est un événement ECS (`event.module: ueba`, `event.dataset: ueba.anomaly`, `user.name`, `siem.ueba.*`), horodaté à la fin de l'heure notée. Son `event.hash` (et l'en-tête `Nats-Msg-Id`) est l'empreinte de « compte | heure | version du modèle » : une passe rejouée ne crée pas de doublon.

La règle `ueba_behavior_anomaly` (niveau `low`, `attack.t1078`) le transforme en alerte. L'alerte entre ensuite dans le circuit normal : risque cumulé par entité (RBA), regroupement en incidents, triage. C'est **voulu** : une anomalie seule ne mérite pas d'alerte haute, mais elle peut faire monter le risque d'un compte déjà visé par d'autres règles.

## 5. Évaluation (mesurée)

Jeu **synthétique** reproductible (`python -m siem_ai evaluate --seed 42`) : 40 comptes, 14 jours (10 d'apprentissage, 4 de test), activité de bureau avec bruit, et 24 heures anormales injectées dans la période de test :

| Type | Injection |
|---|---|
| `nuit` | activité à 3 h, 10 à 20 connexions depuis 4 à 8 adresses |
| `spray` | 20 à 40 échecs depuis 5 à 15 adresses |
| `lateral` | 10 à 20 hôtes distincts |
| `discrete` | légère hausse (2 adresses, 4 hôtes) : volontairement difficile |

Résultat du 2026-12-20 (commit `ad7ce8d`, graine 42) :

| Modèle | VP | FP | FN | Précision | Rappel | Taux de faux positifs | Explication correcte | Par type |
|---|---|---|---|---|---|---|---|---|
| **ECOD** | 18 | 1 | 6 | **94,7 %** | **75,0 %** | **0,2 %** (1 heure sur 600) | 100 % | nuit 6/6, spray 6/6, lateral 6/6, discrete 0/6 |
| Isolation Forest | 7 | 3 | 17 | 70,0 % | 29,2 % | 0,5 % | 100 % | nuit 6/6, spray 1/6, lateral 0/6, discrete 0/6 |

« Explication correcte » : la dimension principale de l'explication est l'une de celles qu'on a modifiées en injectant l'anomalie.

**Lecture honnête :**
- ce sont des données **synthétiques**, pas des données réelles : ces chiffres valident la chaîne et comparent les modèles, ils ne prédisent pas la performance sur un vrai parc ;
- les 6 anomalies manquées sont toutes du type `discrete`, conçu pour être sous le seuil : ECOD ne voit pas une légère hausse, ce qui limite aussi les faux positifs ;
- sur le lab, l'activité d'authentification est faible : la première passe réelle a trouvé 51 heures de référence et aucune heure à noter dans l'heure écoulée. Il n'existe donc pas encore de mesure de faux positifs sur des données réelles.

## 6. Sécurité

| Mesure | Vérification (`check_ai.ps1`) |
|---|---|
| Compte OpenSearch `siem-ai` : lecture de `siem-events-*` seulement | lecture 200, écriture 403, lecture des alertes 403 |
| Compte NATS `ai` : publication sur `events.ueba` seulement | alerte forgée (`alerts.forged`) et API JetStream refusées |
| Réseau Docker interne `siem-ai` (OpenSearch et NATS seulement) | connexion vers 1.1.1.1 et résolution DNS impossibles |
| TLS mutuel vers NATS (certificat client `siem-ai`), CA du lab vers OpenSearch | — |
| Conteneur non root (uid 10001), aucune capacité, `no-new-privileges`, 512 Mo, 1 CPU | — |
| Aucun texte de log dans le modèle (agrégats numériques) | par construction (§2) |

Pas de `read_only` : Compose refuse les secrets alimentés par variable d'environnement sur un service en lecture seule (même limite que `pg-backup`).

**Empoisonnement** ([THREAT_MODEL.md](THREAT_MODEL.md)) : un attaquant qui habitue un compte progressivement peut déplacer la référence. Limites actuelles : fenêtre glissante de 7 jours, seuil recalculé à chaque passe ; il n'y a pas encore de référence figée ni d'alerte sur la dérive du seuil (DEBT-24).

## 7. Exploitation

| Commande (`docker exec siem-ai python -m siem_ai …`) | Effet |
|---|---|
| `serve` | boucle (commande par défaut du conteneur) |
| `run-once` | une passe : référence, notation de la dernière heure complète, publication |
| `publish-test` | publie une anomalie **synthétique** (compte `ueba-test`, `labels.synthetic: true`) pour vérifier la chaîne |
| `evaluate --seed 42 [--json f]` | évaluation hors ligne (§5) |
| `healthcheck` | sain si la dernière passe date de moins de 3 intervalles |

Réglages (`.env`) : `UEBA_MODEL`, `UEBA_CONTAMINATION`, `UEBA_MIN_EVENTS`, `UEBA_BASELINE_DAYS`, `UEBA_INTERVAL_SECS`.

Tests : `docker build --target test ai/` (pytest, 7 tests) ; en CI, job « UEBA Python » (pytest et `pip-audit`) et scan Trivy de l'image.
