# Apprendre avec ce SIEM

Les concepts clés, expliqués simplement. Chaque section sera complétée au fil des phases, avec des exemples tirés du dépôt.

## 1. Qu'est-ce qu'un SIEM ?

Un SIEM (*Security Information and Event Management*) **collecte** les journaux de nombreuses sources, les **normalise**, les **stocke** pour la recherche, puis y **détecte** des comportements suspects et **alerte**. Quand on ajoute de la **réponse automatique**, on parle de SOAR (voir la section 6).

Le pipeline de ce dépôt suit ces étapes dans l'ordre :

`collecte (Vector) → normalisation (ECS) → bus (NATS) → détection (Rust) → stockage et visualisation (OpenSearch) → alerte et réponse`

## 2. La normalisation et ECS

Chaque produit nomme ses champs à sa façon. Pour la même information, on peut trouver `src_ip`, `SourceAddress`, `IpAddress` ou `client.ip`. Sans normalisation, chaque règle devrait connaître tous les formats.

**ECS** (*Elastic Common Schema*) impose un nom unique : `source.ip`, `user.name`, `process.command_line`, `event.category`, etc. On convertit tout à l'entrée, une seule fois. Les règles, les dashboards et la corrélation ne connaissent alors qu'un seul vocabulaire.

Pourquoi ECS plutôt qu'OCSF ici : ECS a des champs natifs pour ATT&CK (`threat.technique.id`), les mappings Sigma vers ECS existent déjà, et l'écosystème OpenSearch l'utilise largement. OCSF est une bonne alternative, plus récente et indépendante des éditeurs.

- ECS : https://www.elastic.co/docs/reference/ecs
- OCSF : https://schema.ocsf.io/

### Ce qu'on a appris en phase 1

**Une même action laisse plusieurs traces.** Un échec de connexion SSH apparaît deux fois :
- dans le log de sshd : `Failed password for alice from 172.19.0.2…` ;
- dans le log d'audit, via PAM : `type=USER_AUTH … res=failed`.

Une fois normalisées, les deux traces portent `event.category: authentication` et `event.outcome: failure`. Une seule règle les couvre donc toutes les deux.

**Les champs `event.*` sont le cœur d'ECS.**
- `event.kind` dit de quoi il s'agit : un événement ou une alerte.
- `event.category` donne la grande famille : `authentication`, `process`, `iam`…
- `event.type` précise la nature : `start`, `creation`, `deletion`…
- `event.action` est le verbe exact, propre à la source : `ssh_login`, `executed`…
- `event.outcome` indique le résultat : `success` ou `failure`.

Les règles de détection s'appuient surtout sur `category` et `outcome`, qui sont stables d'une source à l'autre, plutôt que sur `action`, qui varie selon les sources.

**Un événement auditd est fait de plusieurs enregistrements.** Quand un programme est lancé, le noyau écrit plusieurs lignes qui partagent le même numéro de séquence :
- `SYSCALL` : qui a lancé quoi (pid, uid, exécutable) ;
- `EXECVE` : les arguments ;
- `CWD` : le répertoire courant ;
- `PATH` : les fichiers touchés.

Prise seule, aucune ligne ne suffit pour détecter quoi que ce soit. La transformation `reduce` de Vector les regroupe en un seul événement. Autre piège : quand un argument contient un espace, le noyau l'écrit en hexadécimal (`a2=6375726C…`, c'est-à-dire `curl…`), et il faut le décoder.

**Les tests de normalisation sont des tests de détection.** Si un champ est mal parsé, la règle qui s'appuie dessus ne se déclenchera jamais, et rien ne le signalera. Exemple réel rencontré dans cette phase : sudo n'écrit pas de `TTY=` quand la commande n'a pas de terminal, et la regex ratait ces lignes.

- Langage VRL : https://vector.dev/docs/reference/vrl/
- Tests unitaires Vector : https://vector.dev/docs/reference/configuration/unit-tests/
- Format des enregistrements auditd : https://github.com/linux-audit/audit-documentation/wiki

## 3. Sigma

Sigma est un **format de règles de détection générique**, écrit en YAML. C'est l'équivalent pour les logs de ce que YARA est pour les fichiers. Une règle décrit :

- `logsource` : le type de log concerné (par exemple `product: linux`, `service: auth`) ;
- `detection` : des sélections de champs et de valeurs, avec des modificateurs (`|contains`, `|endswith`, `|re`…) et une `condition` qui les combine (`selection and not filter`).

Les règles Sigma utilisent des noms de champs « bruts » (`CommandLine`, `Image`). Il faut donc une **table de correspondance** vers ECS : c'est le rôle de `rules/mappings/`. C'est aussi la cause la plus fréquente d'une règle qui ne se déclenche jamais.

- Spécification : https://github.com/SigmaHQ/sigma-specification
- Règles communautaires : https://github.com/SigmaHQ/sigma

## 4. La corrélation

Une règle simple regarde **un seul événement**. La corrélation regarde **plusieurs événements dans le temps**, et doit donc garder un état :

- **seuil** (`event_count`) : 10 échecs de connexion pour le même utilisateur en 5 minutes ;
- **valeurs distinctes** (`value_count`) : une IP qui touche 50 ports différents en 1 minute, ce qui ressemble à un scan ;
- **séquence** (`temporal_ordered`) : un bruteforce **puis** une connexion réussie depuis la même IP ;
- **agrégation par entité** (`group-by`) : les compteurs sont tenus séparément pour chaque utilisateur, hôte ou IP.

Ce dépôt suit la spécification officielle des règles de corrélation Sigma :
https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md

## 5. MITRE ATT&CK

ATT&CK est une **base de connaissances des comportements d'attaquants**, organisée en :

- **tactiques**, c'est-à-dire le « pourquoi » : *Initial Access*, *Credential Access*, *Persistence*… ;
- **techniques**, c'est-à-dire le « comment » : par exemple `T1110` *Brute Force*, ou `T1059.001` *PowerShell*.

Annoter chaque alerte avec sa tactique et sa technique permet de voir quelles phases d'une attaque on détecte, et lesquelles on ne voit pas : c'est la « carte ATT&CK » du dashboard.

- https://attack.mitre.org/

## 6. SOAR

SOAR (*Security Orchestration, Automation and Response*) consiste à automatiser la réponse avec des **playbooks** : quand telle alerte survient, on exécute telles actions. Trois garde-fous sont indispensables :

1. **Des modes d'exécution** : `dry-run` (on journalise ce qu'on *aurait* fait), `approval` (un humain valide), `auto`.
2. **Un journal d'audit** de chaque action.
3. **Le rollback** : chaque action connaît son action inverse (débloquer l'IP, réactiver le compte).

## 7. Les briques utilisées

| Brique | Rôle | Documentation |
|---|---|---|
| Vector | Collecte et transformation (langage VRL) | https://vector.dev/docs/ |
| NATS JetStream | Bus de messages persistant | https://docs.nats.io/nats-concepts/jetstream |
| OpenSearch | Stockage et recherche | https://docs.opensearch.org/latest/ |
| OpenSearch ISM | Rétention et cycle de vie des index | https://docs.opensearch.org/latest/im-plugin/ism/index/ |
| Rust et Tokio | Moteur de détection asynchrone | https://tokio.rs/tokio/tutorial |
