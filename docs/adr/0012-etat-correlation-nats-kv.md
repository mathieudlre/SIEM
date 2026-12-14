# ADR-0012 — État de corrélation persistant dans NATS KV

- **Statut :** Accepté le 2026-12-14 (validation du plan de phase 2)
- **Date :** 2026-12-14

## Contexte
Constat REL-04 : les fenêtres de corrélation sont en mémoire. Un redémarrage (crash, mise à jour de règle) les perd ; un lot renvoyé (NAK) peut être compté deux fois.

## Décision
- Instantané de l'état des groupes de corrélation dans un **bucket NATS KV** `CORRELATION`, écrit **après** l'ACK d'un lot, au plus toutes les N secondes (et à l'arrêt propre), avec la **séquence du dernier message traité**.
- Au démarrage : chargement de l'instantané, puis **ignorer** dans la corrélation les messages de séquence ≤ celle de l'instantané (évite le double comptage après relecture).
- Format versionné (`schema_version`), état incompatible = démarrage à vide **journalisé** (pas d'échec).
- Rechargement à chaud des règles (signal ou fichier) : les groupes des règles inchangées sont conservés.
- Le même mécanisme sert aux groupes de `siem-notify`.

## Alternatives
- Rejouer le stream depuis le début de la plus longue fenêtre au démarrage : simple, mais lent et sensible à la rétention.
- Redis : brique en plus, sans gain face à NATS KV déjà déployé.

## Validation
Test d'intégration : 3 échecs, redémarrage du moteur, 2 échecs → une alerte `bruteforce_auth` (aujourd'hui : aucune) ; relecture d'un lot → pas d'alerte en double.
