# Gabarits d'événements synthétiques (lot 9)

Utilisés par `siemctl bench` ; **aucune donnée réelle**. Variables remplacées à
chaque événement, avec une graine fixe (`--seed`) : même graine, mêmes événements.

| Variable | Valeur |
|---|---|
| `{{ts}}` | horodatage RFC 3339 (UTC) |
| `{{ts_win}}` | horodatage `AAAA-MM-JJ HH:MM:SS.mmm` (format Windows du rejeu) |
| `{{ip}}` | adresse interne `10.10.x.y` |
| `{{user}}` | compte fictif (alice, bob, carol, dave, erin, svc-backup) |
| `{{host}}` | hôte (`WKS-LAB01`… pour l'évaluation ; `BENCH-<n>` pour la charge) |
| `{{port}}` | port source 49152-65535 |
| `{{n}}` | compteur unique (rend chaque événement distinct : pas de déduplication) |

- `ecs-benign/` : activité normale **déjà normalisée en ECS**, évaluée directement
  par le détecteur et le corrélateur (`siemctl bench evaluate`) ; chaque alerte
  produite sur ce bruit de fond est un faux positif.
- `windows/` : événements Windows **bruts** (format du rejeu), envoyés à l'entrée
  HTTPS de Vector par `siemctl bench load` : ils traversent toute la chaîne
  (Vector, NATS, moteur, OpenSearch).
