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

### Ce qu'on a appris en phase 3

**Garder deux vues de chaque événement.** La normalisation ECS sert à comparer des sources différentes : un `user.name` reste un `user.name`, qu'il vienne de Windows, de CloudTrail ou de sshd. Mais les champs propres à une source (`GrantedAccess` dans Sysmon, `requestParameters` dans CloudTrail) n'ont pas d'équivalent ECS. On les garde donc sous leur nom d'origine (`winlog.event_data.*`, `aws.cloudtrail.*`). Les règles Sigma de la communauté, écrites avec ces noms, fonctionnent alors telles quelles.

**Ne jamais faire confiance à la forme d'un champ.** Dans les données réelles, on trouve des IP qui valent `-`, des PID en hexadécimal (`0x12d8`), des heures en fuseau local sans indication de fuseau, des `ClientIP` avec un port (`[2001:db8::1]:443`). Chaque cas est traité, et testé, à la normalisation. Et dans OpenSearch, `ignore_malformed` fait qu'une valeur inattendue fait perdre **un champ**, et non l'événement entier.

**Une alerte d'IDS est déjà une détection.** Suricata classe le trafic avec ses propres signatures, et ses alertes portent `event.kind: alert`. Le SIEM ne les refait pas : il les **promeut**, avec une règle Sigma qui y ajoute le contexte ATT&CK. Elles suivent alors le même circuit que les autres alertes (notification, réponse).

**Le point d'entrée des logs est une surface d'attaque.** Un attaquant qui peut écrire dans le SIEM peut y noyer ses traces sous de faux événements, ou faire déclencher de fausses alertes : on parle d'empoisonnement de logs. Le point d'entrée HTTP de rejeu exige donc un mot de passe, même dans le lab.

**Un test qui passe n'est pas forcément un test qui vérifie.** Deux pièges rencontrés dans cette phase :
- le scan nmap NSE ne lançait aucun script, parce que les paquets NSE manquaient. La vérification passait quand même, grâce à une autre requête (sqlmap) qui déclenchait la même règle ;
- un contrôle « Firefox ne doit pas alerter » ne pouvait jamais échouer, parce que la requête ne renvoyait pas le champ testé.

La parade : exiger la détection **précise** attendue, et vérifier qu'un test peut échouer.

- ECS, champs `event.*` : https://www.elastic.co/docs/reference/ecs/ecs-event
- Suricata, format EVE JSON : https://docs.suricata.io/en/latest/output/eve/eve-json-format.html
- OTRF Security-Datasets : https://securitydatasets.com/
- nftables, journalisation : https://wiki.nftables.org/wiki-nftables/index.php/Logging_traffic

## 3. Sigma

Sigma est un **format de règles de détection générique**, écrit en YAML. C'est l'équivalent pour les logs de ce que YARA est pour les fichiers. Une règle décrit :

- `logsource` : le type de log concerné (par exemple `product: linux`, `service: auth`) ;
- `detection` : des sélections de champs et de valeurs, avec des modificateurs (`|contains`, `|endswith`, `|re`…) et une `condition` qui les combine (`selection and not filter`).

Les règles Sigma utilisent des noms de champs « bruts » (`CommandLine`, `Image`). Il faut donc une **table de correspondance** vers ECS : c'est le rôle de `rules/mappings/`. C'est aussi la cause la plus fréquente d'une règle qui ne se déclenche jamais.

- Spécification : https://github.com/SigmaHQ/sigma-specification
- Règles communautaires : https://github.com/SigmaHQ/sigma

### Ce qu'on a appris en phase 2

**Le logsource est un filtre, pas une décoration.** Une règle `product: linux, category: process_creation` ne doit être comparée qu'aux lancements de processus Linux. Le moteur calcule le logsource de chaque événement à partir de ses champs ECS (`rules/mappings/logsources.yml`), puis ignore les règles incompatibles. Sans ce filtre, une règle risque de se déclencher sur un événement qui n'a rien à voir, pour peu qu'il ait un champ du même nom. Exemple : un échec PAM vu par auditd ne déclenche pas la règle « échec SSH », qui porte sur `service: auth`.

**Le mapping se fait une seule fois, au chargement.** Le pipeline (`rules/mappings/ecs.yml`) réécrit les règles : `CommandLine` y devient `process.command_line`. L'autre approche consisterait à convertir chaque événement vers les noms Sigma, ce qui serait bien plus coûteux. C'est la même logique que les « backends » de pySigma, qui traduisent une règle en requête pour un SIEM donné.

**Les tableaux ECS piègent les moteurs naïfs.** En ECS, `event.category` est une liste (`["authentication"]`). Une règle `event.category: authentication` doit donc vérifier que la liste *contient* cette valeur. C'est ce test qui a départagé les crates `sigma-rust` et `rsigma`.

**Une règle sans tests est une règle qui ne marche pas.** Chaque règle a ses événements `match_*` et `nomatch_*` dans `tests/detection/`, et `cargo test` échoue si un des deux manque. Les cas négatifs comptent autant que les positifs : ils mesurent les faux positifs.

**Livraison « au moins une fois » et idempotence.** Un message NATS n'est acquitté qu'une fois ses alertes écrites. Un crash au mauvais moment provoque donc un retraitement, jamais une perte. Pour que ce retraitement ne crée pas de doublon, l'identifiant d'alerte est *calculé* à partir de la règle et de l'événement (un UUID v5) et non tiré au hasard : réécrire la même alerte remplace simplement le document existant.

- pySigma, pipelines de traitement : https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html
- Taxonomie des logsources Sigma : https://sigmahq.io/docs/basics/log-sources.html
- Consommateurs JetStream et acquittements : https://docs.nats.io/nats-concepts/jetstream/consumers

## 4. La corrélation

Une règle simple regarde **un seul événement**. La corrélation regarde **plusieurs événements dans le temps**, et doit donc garder un état :

- **seuil** (`event_count`) : 10 échecs de connexion pour le même utilisateur en 5 minutes ;
- **valeurs distinctes** (`value_count`) : une IP qui touche 50 ports différents en 1 minute, ce qui ressemble à un scan ;
- **séquence** (`temporal_ordered`) : un bruteforce **puis** une connexion réussie depuis la même IP ;
- **agrégation par entité** (`group-by`) : les compteurs sont tenus séparément pour chaque utilisateur, hôte ou IP.

Ce dépôt suit la spécification officielle des règles de corrélation Sigma :
https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md

### Ce qu'on a appris en phase 4

**Une corrélation est une petite base de données en mémoire.** Pour chaque couple (règle, entité), le moteur garde une fenêtre. Pour `event_count`, c'est la liste des instants. Pour `value_count`, c'est un compteur par valeur distincte : on obtient alors le nombre de valeurs distinctes sans tout reparcourir. Le test `value_count` le montre bien : 40 refus sur **le même port** ne forment pas un scan, alors que 20 refus sur **20 ports différents** en forment un.

**Le temps de référence doit être celui de l'événement.** Si l'on utilisait l'heure de traitement, un moteur qui rattrape une heure de retard verrait tous les événements arriver « en même temps », et déclencherait n'importe quoi.

**Il faut éviter la tempête.** Un bruteforce de 10 minutes franchit le seuil de 5 échecs des dizaines de fois. Après un déclenchement, le groupe se tait donc pendant une fenêtre. Ce n'est pas encore de la déduplication au sens strict (phase 5), mais c'est la première défense contre la fatigue d'alerte.

**Les règles de base n'ont pas à alerter.** « Un échec de connexion » n'est pas une alerte : c'est un ingrédient. La convention Sigma `generate: false` le réduit au silence quand une corrélation l'utilise.

**Un firewall ne doit toucher que ses propres règles.** En phase 3, le firewall du lab commençait par `flush ruleset` (« tout effacer »). Il effaçait ainsi les règles que Docker installe pour son DNS interne. La victime ne savait plus résoudre le nom `vector`, et ses logs s'entassaient en silence dans une file d'attente. Rien ne l'a signalé avant qu'un test de bout en bout exige que les échecs SSH soient **indexés**. Deux leçons en découlent : sur une machine partagée, on gère uniquement sa propre table ; et on surveille **l'absence** de logs, pas seulement les erreurs (c'est le rôle du dashboard de santé de la pipeline, en phase 5).

**La mémoire d'un SIEM est une surface d'attaque.** Un attaquant qui envoie des événements depuis des millions d'adresses fictives crée des millions de groupes de corrélation. Le nombre de groupes est donc plafonné, et ce plafond est surveillé par une métrique.

## 5. MITRE ATT&CK

ATT&CK est une **base de connaissances des comportements d'attaquants**, organisée en :

- **tactiques**, c'est-à-dire le « pourquoi » : *Initial Access*, *Credential Access*, *Persistence*… ;
- **techniques**, c'est-à-dire le « comment » : par exemple `T1110` *Brute Force*, ou `T1059.001` *PowerShell*.

Annoter chaque alerte avec sa tactique et sa technique permet de voir quelles phases d'une attaque on détecte, et lesquelles on ne voit pas : c'est la « carte ATT&CK » du dashboard.

- https://attack.mitre.org/

**ATT&CK évolue, et il faut suivre ses versions.** En version 20, MITRE a réorganisé l'ancienne tactique *Defense Evasion* :
- elle s'appelle désormais *Stealth* (TA0005) ;
- une nouvelle tactique, *Defense Impairment* (TA0112), accueille la désactivation des défenses ;
- 149 techniques ont été révoquées et remplacées, par exemple T1562.008 → T1685.002.

Des règles écrites de mémoire, ou plus anciennes, portaient donc des tags périmés. Deux protections en découlent :
- le catalogue généré garde la table des révocations, et le moteur **traduit** les anciens tags ;
- un test refuse les tags périmés dans les règles du dépôt.

- Versions d'ATT&CK : https://attack.mitre.org/resources/versions/
- Données STIX officielles : https://github.com/mitre-attack/attack-stix-data

## 5 bis. Threat intel

Un **indicateur de compromission** (IOC) est une observable connue comme malveillante : adresse IP, domaine, empreinte de fichier. La threat intel répond à la question « ai-je déjà vu ceci ailleurs, chez d'autres victimes ? ».

Trois idées guident cette partie du moteur :

1. **Le coût décide où l'on interroge.** Les IOC locaux et le cache sont vérifiés sur chaque événement : ils sont gratuits et ne font pas d'appel réseau. Les API externes ne sont interrogées que pour les alertes, car elles sont lentes et soumises à quotas (1 000 requêtes par jour sur l'offre gratuite d'AbuseIPDB).
2. **La threat intel enrichit l'événement avant la détection.** Une règle Sigma ordinaire peut alors dire « connexion **réussie** depuis une IP malveillante ». Un échec depuis cette IP est banal ; un succès signifie que l'attaquant a des identifiants valides.
3. **Ne rien divulguer.** Une adresse interne n'a aucun intérêt pour un service public, et elle révélerait la topologie du réseau. Seules les adresses publiques routables sont envoyées. Et une erreur (quota dépassé, HTTP 429) n'est **pas** un verdict « propre » : sinon une IP malveillante serait blanchie pour 6 heures.

- AbuseIPDB : https://docs.abuseipdb.com/
- AlienVault OTX : https://otx.alienvault.com/api
- MISP : https://www.misp-project.org/
- ECS, champs `threat.enrichments` : https://www.elastic.co/docs/reference/ecs/ecs-threat

## 6. SOAR

SOAR (*Security Orchestration, Automation and Response*) consiste à automatiser la réponse avec des **playbooks** : quand telle alerte survient, on exécute telles actions. Trois garde-fous sont indispensables :

1. **Des modes d'exécution** : `dry-run` (on journalise ce qu'on *aurait* fait), `approval` (un humain valide), `auto`.
2. **Un journal d'audit** de chaque action.
3. **Le rollback** : chaque action connaît son action inverse (débloquer l'IP, réactiver le compte).

### Ce qu'on a appris en phase 6

**Le contenu d'une alerte est une entrée hostile.** L'IP, le nom de compte ou l'hôte viennent des logs, donc en partie de l'attaquant. Trois défenses s'empilent :
- la cible est **validée** deux fois, par le SOAR puis par l'agent : une IP doit être une IP ; un compte, un nom POSIX qui ne commence pas par `-` ;
- les commandes sont lancées **sans shell** (`Command::new("nft").args(...)`), si bien qu'une valeur comme `1.2.3.4; flush ruleset` n'est jamais interprétée ;
- l'agent **refuse certaines cibles**. Si un attaquant forge des logs avec l'IP de Vector comme source, un SOAR naïf bloquerait lui-même son collecteur de logs : **le SIEM se rendrait aveugle tout seul**. Vector, le SOAR, `127.0.0.1` et `root` ne sont donc jamais des cibles acceptées.

**Le moindre privilège, façon EDR.** La solution la plus simple pour isoler un conteneur serait de donner le socket Docker au SOAR. Mais ce socket équivaut à un accès root sur la machine hôte, hors du lab. Ici, le SOAR ne fait que **demander** : chaque machine porte un agent qui sait faire trois choses précises, n'obéit qu'à une seule adresse munie d'un jeton, et inscrit chaque ordre dans le syslog. C'est le modèle des EDR (CrowdStrike, Defender…) : le SOC ordonne, l'agent local exécute.

**Un interrupteur général.** `SOAR_MAX_MODE` plafonne tous les playbooks : le mode effectif est le *minimum* des deux. Une seule variable remet tout le SOAR en `dry-run`, y compris pour les actions déjà proposées. En Rust, il suffit de déclarer l'énumération `DryRun < Approval < Auto` dans cet ordre : `#[derive(PartialOrd, Ord)]` fournit la comparaison, et `pb.mode.min(max_mode)` dit tout.

**Une réponse doit pouvoir être défaite, et oubliée.** Chaque réponse de l'agent contient la requête inverse, enregistrée dans le journal. Un blocage d'IP porte en plus une **expiration** (`timeout` des sets nftables) : une IP partagée (NAT, VPN) bannie à tort se libère seule. La quarantaine, elle, coupe aussi les **sessions déjà ouvertes** (pas de règle `ct state established` générale). Elle garde deux portes : le canal de gestion, sans lequel personne ne pourrait lever l'isolement, et l'envoi des logs, sans lequel on ne verrait plus ce que fait la machine isolée.

**Décider sans réseau, agir ensuite.** Les décisions (quelles actions, quel mode, peut-on approuver, peut-on défaire) sont des fonctions pures, testées sans OpenSearch ni agent. Le reste n'est que de l'orchestration. Le journal dans OpenSearch est la **source de vérité** : une validation en attente survit à un redémarrage. L'identifiant d'une action dérive du playbook et de l'alerte (UUID v5), donc une alerte livrée deux fois ne propose pas deux fois la même action.

**Une page d'approbation est une cible.** Si l'analyste est connecté, une page piégée pourrait poster `approve` à sa place (CSRF). L'API exige donc un en-tête `X-SIEM-Request` : un navigateur refuse de l'ajouter depuis un autre site sans autorisation CORS. Et comme la page affiche des valeurs venues de l'attaquant, elle les insère avec `textContent`, jamais avec `innerHTML` (XSS).

**Deux incidents de la phase :**
- deux images compilées en parallèle partageaient le même cache Cargo de BuildKit, et l'extraction des crates est entrée en collision (`File exists`). Le correctif est `sharing=locked` sur les montages de cache ;
- après la recréation de `siem-soar`, son adresse IP pouvait changer alors que l'agent gardait l'ancienne en cache 30 s : les ordres légitimes étaient refusés. Désormais, une requête munie d'un **jeton valide** mais venue d'une adresse inconnue force une nouvelle résolution DNS. Une requête sans jeton n'en déclenche jamais, ce qui évite d'offrir à l'attaquant un moyen de saturer le DNS.

- NIST SP 800-61 Rev. 3, réponse aux incidents : https://csrc.nist.gov/pubs/sp/800/61/r3/final
- MITRE D3FEND (contre-mesures : isolement réseau, verrouillage de compte) : https://d3fend.mitre.org/
- Sets nftables (`timeout`, `flags interval`) : https://wiki.nftables.org/wiki-nftables/index.php/Sets
- OWASP, injection de commandes : https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- OWASP, CSRF (en-tête personnalisé) : https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- axum : https://docs.rs/axum/0.8.9/axum/

## 6 bis. Alerting et fatigue d'alerte

**La fatigue d'alerte** est l'ennemi numéro un d'un SOC. Quand un canal reçoit 200 messages par jour, les analystes cessent de les lire, et la vraie attaque passe inaperçue. Notifier, c'est donc d'abord **choisir de ne pas notifier**. Trois leviers sont en place :

1. **Le routage par niveau.** Une alerte `low` (un échec SSH isolé) reste consultable, mais elle ne réveille personne.
2. **La déduplication.** La garantie « au moins une fois » de NATS peut livrer deux fois la même alerte ; son identifiant permet de l'ignorer la seconde fois.
3. **Le regroupement**, sur le modèle d'Alertmanager (Prometheus). Un bruteforce de 50 tentatives doit produire **un** message « 50 occurrences », pas 50 messages. On attend un peu avant le premier envoi pour regrouper la rafale, puis on espace les mises à jour.

**Un message d'alerte se lit en 5 secondes.** Il doit dire quoi, qui, à quel point c'est grave, et pourquoi (`siem.risk_factors`). Le reste se trouve dans le dashboard, qu'un lien permet d'ouvrir.

**Le contenu d'une alerte vient de l'attaquant.** Un nom d'utilisateur comme `@everyone **URGENT**` ne doit ni pinger tout un serveur Discord, ni se mettre en forme. Il faut donc tout échapper et désactiver les mentions côté API.

**Des dashboards « as code ».** Une configuration cliquée dans une interface est fragile : elle n'a pas d'historique, elle ne se relit pas, et un redéploiement l'efface. Un générateur versionné rend les dashboards reproductibles et vérifiables : le test `_field_caps` détecte une visualisation cassée avant de l'ouvrir. La carte ATT&CK a d'ailleurs révélé un vrai problème de données : les alertes antérieures à l'enrichissement ATT&CK n'ont que les noms courts des tactiques, ce qui créait des doublons.

**Surveiller l'absence, pas seulement les erreurs.** Le panneau « Dernier événement reçu, par source » répond directement à l'incident de la phase 4. Une source qui se tait ne produit aucune erreur : seule une horloge qui ne bouge plus la trahit.

**Le piège de `tokio::select!`.** Quand une branche se termine, les autres sont **annulées**. Écrire le document de santé dans une branche concurrente du traitement d'un lot aurait pu interrompre ce lot à mi-chemin. NATS l'aurait redistribué, et la corrélation aurait compté ses événements deux fois. Avec `select!`, on ne met donc en concurrence que des opérations qu'on peut annuler sans risque.

- Alertmanager, regroupement : https://prometheus.io/docs/alerting/latest/alertmanager/#grouping
- Webhooks Discord : https://discord.com/developers/docs/resources/webhook
- Annulation dans `tokio::select!` : https://tokio.rs/tokio/tutorial/select#cancellation

## 6 ter. Tester et durcir un SIEM

**Un test de détection a deux moitiés.** Vérifier qu'une règle se déclenche ne suffit pas : une règle qui se déclenche sur *tout* passe aussi ce test. Il faut toujours l'événement voisin qui ne doit **pas** la déclencher, celui qui teste la précision (le compte machine `WS01$`, l'échec isolé, le même port répété). Le dépôt l'impose : sans ses deux cas, une règle fait échouer `cargo test`. La même exigence vaut pour chaque corrélation.

**Tester l'outil, pas seulement les règles.** Les règles du lab n'utilisent qu'une partie de Sigma. La matrice `sigma_features.rs` éprouve chaque modificateur et chaque forme de condition, un par un. La prochaine règle importée de SigmaHQ (avec `|base64offset` ou `|cidr`) fonctionnera donc, et une mise à jour de `rsigma` qui casserait un modificateur sera repérée **avant** qu'une détection ne se taise en silence.

**Simuler l'adversaire, à la manière d'Atomic Red Team.** Un test par technique ATT&CK, court, reproductible et sans charge réelle, permet de vérifier la chaîne de bout en bout : collecte, normalisation, détection, alerte. C'est aussi la base de la *detection engineering* : on mesure la couverture technique par technique. Un garde-fou est indispensable : le script vérifie le label `siem.lab=true` et le réseau `internal` avant de lancer quoi que ce soit, et aucune cible n'est paramétrable.

**TLS sans vérification ne protège presque de rien.** Avec `verify_certificate: false`, la connexion est chiffrée, mais n'importe qui sur le chemin peut se faire passer pour OpenSearch et récolter les mots de passe. Une **CA privée** règle le problème : chaque client fait confiance à ce seul certificat racine et vérifie le nom (`opensearch`) inscrit dans le certificat du serveur. La clé de la CA ne quitte pas le conteneur qui l'a créée, et chaque service ne monte que son sous-dossier du volume (`volume.subpath`).

**Le moindre privilège limite la casse.** Avec un compte `admin` partagé, la compromission de n'importe quel collecteur donne tout : effacer les preuves, forger des alertes, créer des comptes. Avec un compte par service, Vector compromis ne peut qu'**ajouter** des événements. Le moteur ne peut pas supprimer d'index, et le SOAR ne lit que son propre journal. C'est ce que vérifie `check_phase7.ps1`, qui attend des **403**.

**Les secrets de démo sont des secrets publics.** La configuration de démo d'OpenSearch crée des comptes dont les mots de passe sont dans la documentation (`kibanaserver`/`kibanaserver`). Le compte `kibanaserver` est même « réservé » : seul un super-administrateur authentifié par **certificat** (`admin_dn`) peut le modifier, d'où le certificat `siem-admin`, que seul `siem-init` possède. On ne peut pas non plus le remplacer par un compte au nom de son choix : OpenSearch accorde les droits du serveur Dashboards au compte **nommé** dans sa configuration de sécurité, que l'API refuse de modifier. Le compte garde donc son nom, mais reçoit un mot de passe secret. Les autres comptes de démo sont supprimés.

**Un conteneur durci limite ce qu'un attaquant peut faire après une faille.** Avec un utilisateur non root, il ne peut modifier aucun fichier système. Sans capacités Linux, il ne peut ni manipuler le réseau ni changer de propriétaire de fichier. Avec `no-new-privileges`, un binaire setuid ne l'élève pas en root. Pour un service qui ne fait que lire NATS et écrire en HTTP, ces réglages ne coûtent rien. Un piège rencontré : `read_only: true` empêche Docker Compose de **copier** dans le conteneur les secrets définis par `environment:`. Les services ne démarraient plus (`/run/secrets/... : No such file`). Un durcissement se teste comme le reste.

**Chercher ses propres secrets.** Le meilleur moyen de savoir si un mot de passe a fui dans git, c'est de le chercher : `check_phase7.ps1` prend chaque valeur de `.env` et la cherche (`git grep -F`) dans tous les fichiers versionnés.

- Atomic Red Team : https://github.com/redcanaryco/atomic-red-team
- Sécurité d'OpenSearch, certificats : https://docs.opensearch.org/latest/security/configuration/tls/
- Super-administrateur et comptes réservés : https://docs.opensearch.org/latest/security/access-control/api/#reserved-and-hidden-resources
- Docker, options de sécurité (`cap_drop`, `no-new-privileges`, `read_only`) : https://docs.docker.com/reference/compose-file/services/
- OWASP Docker Security Cheat Sheet : https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html

## 7. Les briques utilisées

| Brique | Rôle | Documentation |
|---|---|---|
| Vector | Collecte et transformation (langage VRL) | https://vector.dev/docs/ |
| NATS JetStream | Bus de messages persistant | https://docs.nats.io/nats-concepts/jetstream |
| OpenSearch | Stockage et recherche | https://docs.opensearch.org/latest/ |
| OpenSearch ISM | Rétention et cycle de vie des index | https://docs.opensearch.org/latest/im-plugin/ism/index/ |
| Mailpit | Serveur SMTP de test, interface web | https://mailpit.axllent.org/ |
| Vega / Vega-Lite | Visualisations déclaratives (carte ATT&CK) | https://vega.github.io/vega-lite/ |
| Rust et Tokio | Moteur de détection asynchrone | https://tokio.rs/tokio/tutorial |
