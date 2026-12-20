# Moteur de corrélation (lot 8)

Le moteur (`siem-engine`, crate `siem-correlate`) agrège les déclenchements de règles Sigma par entité, au format des [règles de corrélation Sigma](https://github.com/SigmaHQ/sigma-specification) : `event_count`, `value_count`, `temporal`, `temporal_ordered`. Les règles sont dans `rules/sigma/correlation/` ; chacune a des scénarios positifs et négatifs dans `tests/correlation/`.

Choix de conception (inchangés depuis la phase 4) :
- temps = horodatage de l'**événement** (rejeu et retard de traitement corrects) ;
- après un déclenchement, le groupe est remis à zéro et réduit au silence pendant une fenêtre ;
- mémoire bornée : `CORRELATION_MAX_GROUPS` groupes au plus (100 000 par défaut), fenêtres expirées purgées.

## 1. État persistant (ADR-0012)

Avant le lot 8, l'état était en mémoire : un redémarrage du moteur oubliait les fenêtres en cours, et un lot renvoyé en file pouvait être compté deux fois.

```mermaid
sequenceDiagram
    participant N as NATS (EVENTS)
    participant E as siem-engine
    participant K as NATS KV (CORRELATION)
    E->>K: au démarrage : lecture de l'instantané
    K-->>E: groupes, risque cumulé, séquence N
    loop chaque lot
        N->>E: événements
        E->>E: point de reprise, analyse
        alt alertes livrées
            E->>N: ACK
            E->>K: instantané (au plus toutes les 30 s)
        else livraison impossible
            E->>E: retour au point de reprise
            E->>N: NAK (redistribution)
        end
    end
    E->>K: instantané à l'arrêt propre
```

| Mécanisme | Effet |
|---|---|
| Instantané dans le bucket KV `CORRELATION` (clé `engine`) | Groupes de corrélation, risque cumulé par entité, état des détections statistiques (lot 10), séquence du dernier événement traité. Écrit **après** l'acquittement d'un lot, au plus toutes les `STATE_SAVE_INTERVAL_SECS` (30 s), et à l'arrêt propre |
| Reprise au démarrage | Les groupes des règles présentes **et inchangées** sont repris ; un événement de séquence déjà couverte par l'instantané n'est pas recompté |
| Point de reprise par lot | Si les alertes d'un lot ne peuvent pas être livrées (OpenSearch ou NATS indisponible), l'état revient au point de reprise avant le NAK : la redistribution ne compte pas deux fois |
| Format versionné (`schema_version`) | Un instantané d'une autre version ou illisible est ignoré (démarrage à vide, journalisé), jamais une cause d'échec |
| Empreinte des définitions | Type, entrées, groupement, fenêtre, condition, champ et `generate` : modifier l'un d'eux abandonne les groupes de la règle ; changer le titre ou le niveau les conserve |

Droits : le compte NATS `engine` n'accède qu'à **son** bucket (`$KV.CORRELATION.>` et les API de lecture de `KV_CORRELATION`). Le bucket est créé par `siem-init` (compte `admin`), avec une seule version par clé et 1 Mio par valeur (taille maximale d'un message NATS).

Vérifié sur le lab (`check_engine.ps1`) : 3 échecs SSH, instantané sauvegardé, redémarrage du moteur, 2 échecs → l'alerte « bruteforce » (5 échecs en 5 min) part quand même. Avant le lot 8, aucune alerte n'aurait été produite.

## 2. Rechargement à chaud des règles

Toutes les `RULES_RELOAD_INTERVAL_SECS` (30 s), le moteur compare l'empreinte des fichiers de `rules/sigma/` (chemin, taille, date). Si elle a changé :
- les règles Sigma et de corrélation sont relues ;
- les groupes des corrélations inchangées sont conservés (même empreinte de définition) ;
- une règle invalide **refuse** le rechargement : les règles en service restent actives, l'erreur est journalisée et comptée (`siem_rules_reload_errors_total`).

Métriques : `siem_rules_reloads_total`, `siem_rules_reload_errors_total`, `siem_correlation_groups`, `siem_correlation_replayed_skipped_total`, `siem_state_snapshot_bytes`, `siem_state_save_errors_total`.

## 3. Threat intel : hors du chemin critique

| Étape | Où | Coût |
|---|---|---|
| IOC locaux (IP, domaines, SHA-256) + cache des fournisseurs | sur **chaque événement**, avant Sigma | mémoire seulement |
| Fournisseurs externes (AbuseIPDB, OTX, MISP) | sur les **alertes**, après la détection | réseau, sous quotas |

Le lot 8 borne la seconde étape : `INTEL_BUDGET_MS` (2 000 ms) pour **tout un lot** d'alertes. Au-delà, les alertes restantes partent sans TI externe, et leur facteur de risque l'indique (« threat intel externe non consultée (budget de 2000 ms du lot dépassé) ») ; métrique `siem_intel_budget_exceeded_total`. Testé avec un faux MISP qui répond en 5 s : le lot est enrichi en moins de 2 s.

## 4. Cycle de vie des IOC locaux

`rules/intel/local_iocs.yml` accepte désormais :

| Champ | Rôle |
|---|---|
| `type` | `ip` (défaut, adresse ou plage CIDR), `domain` (sous-domaines compris), `sha256` |
| `confidence` | `high`, `medium`, `low` |
| `valid_until` | Date (AAAA-MM-JJ ou RFC 3339) au-delà de laquelle l'indicateur est ignoré |
| `added` + `decay_days` | La confiance baisse d'un cran tous les `decay_days` jours (High → Medium → Low → inactif) |

Champs ECS comparés : `source.ip`, `destination.ip` ; `dns.question.name`, `url.domain`, `destination.domain` ; `file.hash.sha256`, `process.hash.sha256`. Deux règles Sigma transverses s'appuient sur ces annotations : « Résolution ou accès à un domaine malveillant connu » et « Fichier ou processus dont l'empreinte est malveillante connue ».

## 5. Limites

- L'instantané doit tenir dans 1 Mio (taille maximale d'un message NATS) : au-delà, la sauvegarde échoue (comptée et journalisée) et le moteur continue en mémoire (DEBT-22).
- Entre deux instantanés (30 s), un arrêt brutal (crash, `kill -9`) perd les déclenchements de cet intervalle ; les événements non acquittés sont, eux, redistribués.
- Les groupes de `siem-notify` ne sont pas encore persistés (prévu par l'ADR-0012, non fait).
- Les domaines et empreintes ne sont comparés qu'aux IOC **locaux** : les fournisseurs externes restent interrogés sur les IP seulement.
