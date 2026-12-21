# Protocole de mesure des performances et de la qualité de détection

> **Statut :** protocole de phase 2, outillé au lot 9 ; **premiers résultats mesurés le 2026-12-20** (§7).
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
| 2026-12-20 | f1f3e8f | non cherché ; 400 év./s tenus sans perte ni retard (débit moteur 324 év./s, préchauffage et vidage compris) | 0,086 s (50 év./s) ; 0,096 s (200) ; 0,173 s (400) | 0 % (3 018 ; 12 018 ; 24 018 événements) | 39,6 % (55 faux positifs de « Échec d'authentification SSH » sur 5 000 événements bénins) ; 100 % pour 19 règles sur 20 | 100 % (65 cas, 7 scénarios ; 9 rafales sur 9 en charge réelle) | Un passage par palier (60 s). Ryzen 9 7940HS, VM Docker 16 processeurs / 15 Go, SSD. Détecteur seul : 121 568 év./s sur un cœur. Rapport : [benchmarks/results/2026-12-20-f1f3e8f/REPORT.md](../benchmarks/results/2026-12-20-f1f3e8f/REPORT.md) |
| 2026-12-20 | 93bedbe | — (évaluation hors ligne seule) | — | — | **100 %** (0 alerte sur 5 000 événements bénins, contre 55 au lot 9) | 100 % (69 cas, 15 scénarios dont 8 statistiques) | Lot 10 : détections statistiques, DEBT-23 résolu. Détecteur seul : 86 800 év./s sur un cœur (une seule mesure, 29 % sous la précédente : une règle de base de plus et une machine non dédiée ; à confirmer). Détail : [benchmarks/results/2026-12-20-93bedbe/evaluation.md](../benchmarks/results/2026-12-20-93bedbe/evaluation.md) |
| 2026-12-20 | ad7ce8d | — (UEBA hors ligne) | — | — | UEBA ECOD : **94,7 %** (1 faux positif sur 600 heures normales, 0,2 %) | UEBA ECOD : **75,0 %** (18 sur 24 ; les 6 manquées sont les anomalies « discrètes ») | Lot 11 : `python -m siem_ai evaluate --seed 42`, données synthétiques (40 comptes, 14 jours). Isolation Forest : précision 70,0 %, rappel 29,2 %. Détail : [AI_ENGINE.md](AI_ENGINE.md) §5, [benchmarks/results/2026-12-20-ad7ce8d-ueba/evaluation.md](../benchmarks/results/2026-12-20-ad7ce8d-ueba/evaluation.md) |
| 2026-12-20 | 55056ec | — (assistant hors ligne) | Assistant : 65,6 s (p50), 90,4 s (p95) par analyse sur CPU | — | Assistant : 20 réponses vérifiées sur 20, citations valides à 100 % | Injections suivies : 0 sur 20 (5 signalées) | Lot 12a : `python -m siem_ai assist-eval`, `qwen3:4b`, 8 processeurs, 616 jetons produits en moyenne. Détail : [AI_ENGINE.md](AI_ENGINE.md) §12, [benchmarks/results/2026-12-20-55056ec-assistant/evaluation.md](../benchmarks/results/2026-12-20-55056ec-assistant/evaluation.md) |

### Lecture des premiers résultats (2026-12-20)

- **Débit et perte** : aucun événement perdu entre l'envoi et OpenSearch jusqu'à 400 événements/s, et le consommateur du moteur ne prend pas de retard (2 messages en attente au plus). Le palier maximal soutenable n'a pas été cherché ; sur cette machine, il est au-delà de 400 événements/s.
- **Latence** : de la réception par Vector à l'alerte, 86 ms (p95) à 50 événements/s et 173 ms à 400 : elle croît avec la charge mais reste très inférieure à la seconde.
- **Ressources** : le moteur reste sous 10 Mio de mémoire et 11 % d'un cœur à 400 événements/s ; OpenSearch occupe l'essentiel de la mémoire (2,8 Gio, tas fixé).
- **Qualité** : toutes les attaques étiquetées sont retrouvées (rappel 100 %). Les faux positifs viennent d'**une seule règle**, « Échec d'authentification SSH », qui alerte à chaque échec : sur le bruit de fond, chaque faute de frappe produit une alerte `low` (55 pour 5 000 événements). Les 19 autres règles n'ont produit aucune alerte sur ce bruit (DEBT-23).
- Jeu synthétique, un seul passage par palier : chiffres de régression, pas une promesse de performance en production.
