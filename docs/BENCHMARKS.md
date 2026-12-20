# Protocole de mesure des performances et de la qualité de détection

> **Statut :** protocole de phase 2. **Aucun résultat n'a encore été mesuré.**
> Règle absolue : un chiffre n'entre dans ce document que s'il sort d'une exécution réelle du protocole, avec la date, le commit et l'environnement. Une estimation est toujours marquée « estimation ».

## 1. Objectifs

Mesurer de façon **reproductible** :

| Métrique | Définition | Source de la mesure |
|---|---|---|
| **EPS soutenu** | Événements par seconde traités par le moteur sans croissance du retard pendant 10 min | `rate(siem_events_received_total[1m])` + lag du consommateur stable |
| **Latence d'ingestion** | `event.ingested − @timestamp` (génération → Vector) | Champs ECS (après lot 5) |
| **Latence bus** | Publication NATS → lecture par le moteur | `siem_event_lag_seconds` (existant) moins la latence d'ingestion |
| **Latence de détection** | `@timestamp` de l'alerte − `@timestamp` de l'événement déclencheur | Documents `siem-alerts-*` |
| **Temps d'évaluation** | Durée Sigma par événement | `siem_detection_duration_seconds` (existant) |
| **Temps de réponse API** | p50 / p95 / p99 par route | Métriques HTTP de `siem-api` (lot 6) + générateur de charge |
| **Temps de recherche** | Durée d'une requête type (24 h, filtre entité + agrégation) | `took` d'OpenSearch, 30 répétitions |
| **CPU / RAM** | Par conteneur, moyenne et maximum | `docker stats` échantillonné toutes les 5 s |
| **Stockage** | Octets par événement indexé, croissance par jour | `_cat/indices` avant / après |
| **Taux de perte** | `1 − (événements indexés / événements envoyés)` et idem pour les événements analysés | Compteurs du générateur vs OpenSearch vs `siem_events_received_total` |
| **Faux positifs** | Alertes sur le jeu bénin / événements bénins | Jeu étiqueté (§4) |
| **Précision / rappel** | Par règle et globalement, sur le jeu étiqueté | Script d'évaluation (§4) |
| **MTTD** | Moyenne de (première alerte − premier événement malveillant) par scénario | Jeu étiqueté + alertes |
| **MTTR** | Moyenne de (clôture de l'incident − ouverture) | `incident` dans PostgreSQL (après lot 7) |
| **Coût IA** | Jetons d'entrée et de sortie, durée, nombre d'appels par analyse ; coût monétaire si fournisseur distant | Table `ai_analysis` + métriques `siem-ai` (lots 11-12) |

## 2. Environnement de référence

Chaque exécution enregistre dans `benchmarks/results/<date>-<commit>/env.json` :

- commit Git, `docker compose version`, version de Docker Desktop ;
- processeur, nombre de cœurs, RAM de l'hôte et RAM allouée à la VM WSL2 ;
- type de disque ;
- `mem_limit` de chaque service, `OPENSEARCH_HEAP` ;
- nombre de règles chargées et de corrélations.

Conditions : stack démarrée depuis **plus de 5 min**, état « healthy », aucune autre charge lourde sur l'hôte, index du jour supprimés avant le début (données de lab uniquement).

## 3. Générateur de charge

Réalisé au lot 9 : `siemctl bench load` (Rust), orchestré par `scripts/run_bench.ps1`, qui :

1. lit des **gabarits d'événements synthétiques** versionnés dans `benchmarks/templates/` (un par source : SSH, auditd, Sysmon, CloudTrail, nginx, nftables, Suricata) ;
2. remplit les champs variables (IP de documentation RFC 5737, utilisateurs fictifs, horodatage courant) avec une **graine fixe** (reproductible) ;
3. injecte un pourcentage configurable d'**événements malveillants étiquetés** (champ `labels.bench_truth`) issus des scénarios de `scripts/simulate_attacks.sh` ;
4. envoie au **point d'entrée HTTP de Vector** (même chemin que le rejeu), à un débit cible constant ou en paliers ;
5. compte ce qu'il a envoyé et écrit un manifeste.

Données : **uniquement synthétiques** ou publiques autorisées (OTRF Security-Datasets, licence MIT, déjà référencées par `scripts/fetch_datasets.ps1`). Aucune donnée de production.

## 4. Qualité de détection

**Jeu étiqueté** `benchmarks/datasets/labeled/` :

- tous les cas `tests/detection/*/match_*.json` (vrais positifs attendus) et `nomatch_*.json` (négatifs) ;
- les scénarios de `tests/correlation/` ;
- un **bruit de fond bénin** généré (connexions réussies normales, navigation web, commandes courantes) ;
- les scénarios d'attaque rejoués avec leur étiquette de vérité.

Réalisé au lot 9 (`siemctl bench evaluate --seed 42 --benign 5000`). Écart : le MTTD par scénario n'a pas de sens hors ligne (détection instantanée) ; il est remplacé par la **latence de détection** mesurée en charge réelle. Le MTTR et le MTTA viennent des incidents (`/api/incidents/metrics`, lot 7).

**Script d'évaluation** (`siemctl bench evaluate`) : apparie chaque alerte à l'étiquette de l'événement source, puis calcule par règle : VP, FP, FN, précision `VP/(VP+FP)`, rappel `VP/(VP+FN)`, et le MTTD par scénario.

Limite à afficher avec chaque résultat : un jeu synthétique **surestime** la qualité face à des données réelles ; la mesure sert à détecter les **régressions**, pas à promettre une performance en production.

## 5. Procédure

| Étape | Durée | Action |
|---|---|---|
| 1 | 5 min | Préchauffage à 10 % du débit cible |
| 2 | 10 min / palier | Paliers croissants (ex. 100, 250, 500, 1 000 EPS — **valeurs de départ à ajuster**, non mesurées) |
| 3 | — | Arrêt au premier palier où le retard du consommateur croît en continu ou où une perte apparaît : le palier précédent est l'**EPS soutenu** |
| 4 | 10 min | Palier soutenu avec 1 % d'événements malveillants : latences et qualité |
| 5 | — | 30 requêtes de recherche types et 1 000 appels API par route (après lot 6) |
| 6 | — | Export : métriques Prometheus (`query_range`), `docker stats`, `_cat/indices`, rapport d'évaluation |

Chaque mesure est répétée **3 fois** ; on publie la médiane et l'écart.

## 6. Format des résultats

```text
benchmarks/results/<AAAA-MM-JJ>-<commit>/
  env.json          environnement (§2)
  manifest.json     ce que le générateur a envoyé
  metrics.json      séries Prometheus exportées
  docker_stats.csv
  evaluation.json   précision, rappel, MTTD par règle et scénario
  REPORT.md         synthèse lisible, générée
```

## 7. Résultats

| Date | Commit | EPS soutenu | Latence détection p95 | Perte | Précision | Rappel | Notes |
|---|---|---|---|---|---|---|---|
| — | — | *non mesuré* | *non mesuré* | *non mesuré* | *non mesuré* | *non mesuré* | Protocole défini en phase 2 ; outillage au lot 9 |
