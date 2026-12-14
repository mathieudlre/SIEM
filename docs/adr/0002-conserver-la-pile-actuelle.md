# ADR-0002 — Conserver Vector, NATS JetStream, OpenSearch et le moteur Rust

- **Statut :** Accepté (rétro), confirmé par l'audit de phase 1
- **Date :** 2026-12-14

## Contexte
La consigne demande une plateforme modulaire sans surarchitecture. L'audit ([AUDIT.md](../AUDIT.md)) montre une chaîne fonctionnelle, testée et durcie.

## Décision
On garde :
- **Vector** (collecte, normalisation, buffers disque) ;
- **NATS JetStream** (bus durable, consommateurs durables, déduplication par `Nats-Msg-Id`, KV disponible) ;
- **OpenSearch** (indexation, recherche, ISM, sécurité, journal d'audit) et **OpenSearch Dashboards** (exploration) ;
- le **workspace Rust** (détection, corrélation, enrichissement, notification, réponse).

On **n'ajoute pas** : Kafka, ClickHouse, maillage de microservices, Elasticsearch.

## Alternatives écartées
| Alternative | Pourquoi pas |
|---|---|
| Kafka | Exploitation plus lourde ; JetStream couvre la durabilité et le rejeu au volume d'un lab |
| ClickHouse | Pertinent à très fort volume analytique ; pas de besoin mesuré |
| OpenSearch Security Analytics comme moteur | Ferait doublon avec le moteur Rust, testé et explicable |
| Réécriture en Python/Go | Aucun gain ; perte des tests et du durcissement |

## Conséquences
- Toute nouvelle brique doit justifier un besoin non couvert (voir ADR-0004 pour PostgreSQL).
- Un changement de cette décision exige des mesures (voir [BENCHMARKS.md](../BENCHMARKS.md)).
