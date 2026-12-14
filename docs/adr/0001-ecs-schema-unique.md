# ADR-0001 — ECS comme schéma unique des événements

- **Statut :** Accepté (rétro)
- **Date :** 2026-12-14

## Contexte
Les sources (syslog, auditd, Sysmon, CloudTrail, M365, nginx, nftables, Suricata) nomment différemment les mêmes informations. Les règles, la corrélation et les dashboards ont besoin d'un vocabulaire unique.

## Décision
Toutes les sources sont converties en **ECS** dans Vector (VRL), **avant** le bus. Le moteur ne voit qu'un format. Version courante : ECS 8.17.0.

## Alternatives
- **OCSF** : standard neutre, classes d'événements versionnées. Écarté : l'outillage Sigma (pipelines de mapping) et OpenSearch Dashboards sont orientés ECS, et ECS a des champs ATT&CK natifs (`threat.*`).
- **Schéma maison** : écarté (aucune interopérabilité).

## Conséquences
- Un fichier VRL et ses tests par source (convention existante).
- **À compléter** (lot 5 de la roadmap) : `event.original`, `event.hash`, `event.ingested`, version ECS centralisée.
- Un export OCSF reste possible en sortie si un consommateur l'exige.

## Validation
`scripts/test_vector.ps1` (et `vector test` en CI, ADR-0010).
