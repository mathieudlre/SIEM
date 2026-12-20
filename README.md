# SIEM hybride de lab

Un SIEM de homelab pour apprendre. La collecte, le stockage et la visualisation reposent sur des briques open source éprouvées (Vector, NATS JetStream, OpenSearch). La détection, la corrélation et la réponse sont assurées par un **moteur maison écrit en Rust**.

> ⚠️ **Lab uniquement.** Aucune action de réponse ne doit toucher une machine hors du lab. Le mode `dry-run` est actif par défaut (`SOAR_MAX_MODE=dry-run`).

## État d'avancement

| Phase | Contenu | État |
|---|---|---|
| 0 | Arborescence, compose minimal (OpenSearch, Dashboards, NATS), docs | ✅ |
| 1 | Collecte Linux (syslog, auth, auditd rejoué) → Vector → ECS → OpenSearch + NATS | ✅ |
| 2 | Moteur Rust : NATS → Sigma (3 règles) → alertes OpenSearch + NATS, métriques Prometheus | ✅ |
| 3 | Sources Windows (rejeu OTRF), CloudTrail, M365, nginx, firewall nftables, Suricata + 7 règles | ✅ |
| 4 | Corrélation avec état (seuils, valeurs distinctes, séquences), ATT&CK v20, threat intel, score de risque | ✅ |
| 5 | Notifications (regroupement, Discord, email), 4 dashboards versionnés, santé de la pipeline | ✅ |
| 6 | SOAR : playbooks YAML, modes dry-run / approval / auto, validation humaine, journal, retour arrière, agent de réponse | ✅ |
| 7 | Tests et durcissement : matrice Sigma, couverture imposée, `simulate_attacks.sh`, CA et TLS vérifié, comptes à moindre privilège, conteneurs durcis | ✅ |

La suite est organisée en **lots** (audit, architecture cible et roadmap dans [docs/](docs/ROADMAP.md)) :

| Lot | Contenu | État |
|---|---|---|
| 0 | CI (tests, lint, Vector, cargo-deny, gitleaks, Trivy), documentation d'audit et d'architecture, ADR | ✅ |
| 1 | Durcissement : comptes NATS minimaux, comparaison de jetons à temps constant, entrée de rejeu limitée, images épinglées par digest | ✅ |
| 2 | Sauvegardes OpenSearch planifiées et testées, alertes d'exploitation Prometheus notifiées par `siem-notify` | ✅ |
| 3 | TLS mutuel interne : NATS (tous les services), SOAR → agent de réponse (identité `siem-soar` exigée), entrée de rejeu en HTTPS | ✅ |
| 4 | Comptes nominatifs (Argon2id, sessions, verrouillage), rôles, quatre yeux pour l'isolement, journal d'audit chaîné vérifiable, comptes analystes OpenSearch | ✅ |
| 5 | Qualité d'ingestion : brut conservé (`event.original`), empreinte d'identité et déduplication (Vector, NATS, OpenSearch), validation stricte dans le moteur et file des invalides (DLQ) | ✅ |
| 6a | Plan de contrôle : PostgreSQL, service `siem-api` (triage des alertes, verdicts, assignation, recherche bornée, contrat OpenAPI), journal d'audit en base en ajout seul, interface sans script en ligne | ✅ |
| 6b | Décisions SOAR via `siem-api` (API du SOAR fermée à tout autre client par TLS mutuel, page :9102 retirée), journal d'audit unique en base, sauvegarde `pg_dump` quotidienne testée, resynchronisation du statut dans OpenSearch | ✅ |
| 7 | Gestion des incidents : cycle de vie à 8 états, regroupement automatique des alertes (même source ou même hôte, alertes de contexte), timeline, tâches, preuves hachées en ajout seul, rapport Markdown, MTTA et MTTR | ✅ |
| 8 | Moteur : état de corrélation persistant (NATS KV) et point de reprise par lot, rechargement à chaud des règles, budget de temps pour la TI externe, risque cumulé par entité (RBA), IOC locaux avec expiration et décroissance (IP, domaines, SHA-256) | ✅ |

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    L[Victime Linux<br/>sshd + rsyslog + auditd]
    W[Rejeu OTRF<br/>Sysmon / Security]
    WV[VM Windows optionnelle<br/>Winlogbeat]
    N[Suricata]
    FW[Firewall nftables<br/>du lab]
    WEB[Nginx victime]
    C[Rejeu CloudTrail / M365]
  end
  L & W & WV & N & FW & WEB & C --> V[Vector<br/>parsing + normalisation ECS]
  V -->|events.*| NATS[(NATS JetStream)]
  V -->|_bulk| OS[(OpenSearch)]
  NATS --> E[Moteur Rust<br/>Sigma · corrélation · ATT&CK · TI · dédup]
  E -->|alertes| OS
  E -->|alerts.*| NATS
  NATS -->|alerts.*| NT[siem-notify<br/>regroupement]
  NT --> D[Discord / email]
  NATS -->|alerts.*| S[siem-soar<br/>playbooks · modes · journal]
  A[Analyste<br/>siem-api :9104 · siemctl] -->|approuve · refuse · défait| API[siem-api<br/>comptes · rôles · audit en base]
  API -->|mTLS| S
  S -->|faits de service, mTLS| API
  S -->|journal des actions| OS
  S -->|mTLS + jeton| AG[lab-agent sur la victime<br/>blocage IP · comptes · quarantaine]
  AG -.->|nftables · usermod| L
  E -->|/metrics| P[Prometheus]
  OS --> OSD[OpenSearch Dashboards]
  TI[IOC locaux · AbuseIPDB · OTX · MISP externe, en option] -.-> E
```

**Principes de conception :**

- **Vector écrit à la fois dans OpenSearch et dans NATS.** Si le moteur Rust est arrêté (recompilation, crash), la recherche brute continue de fonctionner, et JetStream garde les événements jusqu'à ce que le moteur les reprenne.
- **Un seul schéma, ECS** (Elastic Common Schema). Toutes les sources y sont converties dans Vector, avant le bus. Le moteur ne voit donc qu'un seul format.
- **Le moteur n'a aucun privilège système, le SOAR non plus.** Une action de réponse est demandée à un **agent installé sur la machine du lab** (`lab-agent`, comme un EDR), par une API HTTP authentifiée. Le SOAR n'a ni socket Docker, ni accès root : il ne peut agir que sur les machines qui portent un agent.

## Budget mémoire

L'hôte a 31 Go ; la VM WSL2 de Docker Desktop en voit 16 Go.

| Service | `mem_limit` | Phase | Remarque |
|---|---|---|---|
| opensearch | 3 Go (heap 1,5 Go) | 0 | La heap vaut environ 50 % de la limite : le reste sert au cache disque de Lucene |
| opensearch-dashboards | 1 Go | 0 | Node.js |
| nats | 256 Mo | 0 | JetStream sur disque, plafonné à 2 Go |
| vector | 256 Mo | 1 | ~50 Mo mesurés |
| victim-linux | 128 Mo | 1 | ~5 Mo mesurés, plus `lab-agent` (phase 6, ~3 Mo) |
| attacker | 64 Mo | 1 | |
| siem-init, certs-init, storage-init | 64 Mo chacun | 1, 7, lot 2 | S'arrêtent après l'initialisation |
| siem-engine (Rust) | 256 Mo | 2 | Image d'environ 100 Mo (build multi-étapes) |
| prometheus | 256 Mo | 2 | Rétention 7 jours |
| siem-notify (Rust) | 64 Mo | 5 | Notifications |
| mailpit | 64 Mo | 5 | Serveur SMTP du lab |
| suricata | 768 Mo | 3 | ~435 Mo mesurés : règles ET Open en mémoire, 2 threads |
| victim-web (nginx), lab-firewall | 64 Mo chacun | 3 | Moins de 5 Mo mesurés |
| siem-soar (Rust) | 64 Mo | 6 | Playbooks, API de validation |
| postgres | 256 Mo | lot 6 | ~42 Mo mesurés (2026-12-19, ~500 alertes) : état des alertes, journal d'audit |
| siem-api (Rust), siem-api-migrate | 64 Mo chacun | lot 6 | ~7 Mo mesurés ; la migration s'arrête après exécution |
| **Total socle (fin de projet)** | **≈ 6 Go** | | |

Zeek et une instance MISP ne font **pas** partie de la stack : il n'existe aucun profil Compose `zeek` ni `misp`. MISP peut être interrogé comme fournisseur de threat intel s'il tourne ailleurs (`MISP_URL`, voir « Threat intel »). Zeek est une piste de la roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)).

## Installation

Prérequis : Docker Desktop (backend WSL2), avec au moins 8 Go alloués à sa VM.

```powershell
./scripts/init_env.ps1
```

Ce script crée `.env` à partir de `.env.example` et remplace chaque `CHANGE_ME` par un secret aléatoire. Il ne modifie **jamais** une valeur déjà renseignée et n'affiche aucun secret : on peut le relancer après une mise à jour qui ajoute des clés. Pour choisir ses propres valeurs, copier `.env.example` en `.env` et l'éditer à la main. Le mot de passe d'OpenSearch doit alors comporter une majuscule, une minuscule, un chiffre et un caractère spécial. Il faut éviter le caractère `$`, que Docker Compose interprète.

```powershell
docker compose up -d
```

```powershell
docker compose ps
```

Au bout d'environ une minute, les trois services doivent être à l'état `healthy`.

| Interface | URL | Identifiants |
|---|---|---|
| OpenSearch Dashboards | http://localhost:5601 | `admin` / `OPENSEARCH_ADMIN_PASSWORD` |
| API OpenSearch | https://localhost:9200 (certificat de la CA du lab, voir « Tests et durcissement ») | idem |
| Monitoring NATS | http://localhost:8222 | — |
| Prometheus | http://localhost:9090 | — |
| Emails d'alerte (Mailpit) | http://localhost:8025 | — |
| Métriques des notifications | http://localhost:9101/metrics | — |
| Métriques du moteur | http://localhost:9100/metrics | — |
| Triage des alertes et validation des actions SOAR (siem-api) | http://localhost:9104 | compte nominatif (`analyst` pour trier, `responder` pour décider ; voir docs/API.md) |

Vérification rapide de l'état du cluster :

```powershell
./scripts/check_phase0.ps1
```

Vérification de bout en bout de la collecte Linux : le script génère de vraies connexions SSH depuis l'attaquant, rejoue des enregistrements auditd, puis interroge OpenSearch et NATS.

```powershell
./scripts/check_phase1.ps1
```

Tests unitaires de la normalisation (Vector) :

```powershell
./scripts/test_vector.ps1
```

Pour explorer les événements : dans Dashboards, ouvre **Discover** et choisis l'index pattern `siem-events-*`. Quelques filtres utiles :

- `event.action:ssh_login and event.outcome:failure` : les échecs de connexion SSH ;
- `event.module:auditd and event.action:executed` : les commandes exécutées.

## Le lab

| Conteneur | Rôle | Réseau |
|---|---|---|
| `victim-linux` | Debian 13 avec sshd et rsyslog. Compte `alice` (mot de passe `LAB_VICTIM_PASSWORD`, sudo sans mot de passe). Agent de réponse `lab-agent` sur le port 7070 (phase 6) | `siem-lab` |
| `victim-web` | nginx 1.30, logs d'accès en JSON envoyés en syslog UDP | espace réseau de `victim-linux` |
| `lab-firewall` | nftables avec journalisation (NFLOG → ulogd2 → JSON). SSH et HTTP sont acceptés, tout le reste est refusé. Le set `blocklist4` (entrées avec expiration) est alimenté par le SOAR | espace réseau de `victim-linux` |
| `suricata` | Suricata 8.0.8 avec les règles ET Open (téléchargées au build) et 2 règles du lab (`collectors/suricata/local.rules`) | espace réseau de `victim-linux` |
| `attacker` | Alpine avec ssh, sshpass, nmap (avec les scripts NSE), hydra, curl | `siem-lab` |

Le réseau `siem-lab` est `internal` : il n'a aucune route vers Internet ni vers ton réseau local. Seuls Vector (pour recevoir les logs) et `siem-soar` (pour joindre les agents) sont reliés à la fois au lab et au backend du SIEM.

**Un « serveur » fait de quatre conteneurs.** nginx, le firewall et Suricata partagent l'espace réseau de `victim-linux` (`network_mode: service:victim-linux`). Ils ont donc la même adresse IP, et **les capteurs voient tout le trafic qui arrive sur ce serveur**, exactement comme sur une machine réelle.

Quelques attaques à lancer depuis l'attaquant, uniquement contre le lab :

```powershell
docker compose exec attacker nmap -sS -Pn -p 1-1000 victim-linux
```

Ce scan de ports laisse ses traces au firewall (un `FW-DROP` par port fermé) et déclenche l'alerte Suricata « LAB Scan de ports ».

```powershell
docker compose exec attacker nmap -Pn -p 80 --script http-title victim-linux
```

Ce scan web se repère à son User-Agent dans les logs nginx, et déclenche la signature ET Open « ET SCAN Possible Nmap User-Agent ».

## Sources rejouées : Windows, AWS, Microsoft 365

Windows ne tourne pas dans Docker, et le cloud n'est pas dans le lab. Ces sources sont donc **rejouées** avec `siemctl replay`, qui les envoie au point d'entrée **HTTPS** de Vector (`https://127.0.0.1:8080`, certificat de la CA du lab depuis le lot 3). Ce point d'entrée est authentifié (`REPLAY_PASSWORD` dans `.env`), car il est aussi joignable depuis le réseau du lab : sans mot de passe, l'attaquant pourrait y injecter de faux logs. Il est aussi **limité** : 2 000 événements par seconde au plus, et 256 Kio par événement. Un événement plus gros est remplacé par un événement témoin étiqueté `oversized`, visible dans `siem-events-unknown-*`.

`siemctl` vérifie le certificat de Vector avec la CA du lab : il cherche `lab-ca.crt` dans le dossier courant ou un dossier parent (ou `--ca-file`, `SIEM_CA_FILE`). À exporter une fois, puis après toute recréation du volume `certs` :

```powershell
./scripts/export_ca.ps1
```

Puis, depuis le dossier `engine` :

```powershell
cargo run -q --release -p siemctl -- replay --source windows ..\tests\samples\windows\powershell_encoded.json
```

```powershell
cargo run -q --release -p siemctl -- replay --source cloudtrail ..\tests\samples\cloudtrail\disable_logging.json
```

```powershell
cargo run -q --release -p siemctl -- replay --source m365 ..\tests\samples\m365\inbox_forwarding.json
```

| Source | Échantillons versionnés (synthétiques) | Données réelles |
|---|---|---|
| Windows (Security, Sysmon, PowerShell) | `tests/samples/windows/` : PowerShell `-Enc`, création de compte AD, bruteforce de sessions | `./scripts/fetch_datasets.ps1` télécharge des datasets [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (licence MIT, figés sur un commit) dans `datasets/otrf/` |
| AWS CloudTrail | `tests/samples/cloudtrail/` : `StopLogging`, `DeleteTrail`, utilisateur IAM administrateur | Tout export `{"Records": [...]}` |
| Microsoft 365 | `tests/samples/m365/` : règle de transfert du courrier | Tout export JSON du journal d'audit unifié |

**Horodatage.** Chaque événement rejoué est horodaté **au moment de l'envoi**, et son heure d'origine est conservée dans `siem.replay.original_timestamp`. On ne recale pas les heures d'origine, parce que dans les datasets Windows `TimeCreated` est souvent en heure locale alors que `UtcTime` (Sysmon) est en UTC : un recalage mélangerait les deux fuseaux.

**Brancher une vraie VM Windows** (option non testée dans ce dépôt, faute de VM) :
1. installer Sysmon et NXLog CE ;
2. configurer une sortie `om_http` qui envoie du JSON vers `http://<hôte>:8080/windows`, en authentification basic avec l'utilisateur `replay`.

Le format plat de NXLog est celui des datasets OTRF : la même normalisation s'applique. Il faudra aussi exposer le port 8080 au réseau de la VM, alors qu'il n'est lié qu'à `127.0.0.1` par défaut.

Pour se connecter à la victime à la main, depuis l'attaquant :

```powershell
docker compose exec attacker ssh alice@victim-linux
```

**auditd est rejoué, pas exécuté.** Sous Docker Desktop (WSL2), le noyau refuse de configurer l'audit depuis un conteneur, même en mode `--privileged`, car Docker n'a pas accès au namespace PID initial. La victime rejoue donc des enregistrements réalistes (`docker compose exec victim-linux replay-auditd`). Le reste de la chaîne est identique à la réalité. Sur une vraie VM Linux, utilise `collectors/linux-host/audit.rules` et `lab/victim-linux/rsyslog.conf`.

## Arborescence

```
collectors/   configs Vector (VRL par source), Suricata
config/       configs des services du socle (OpenSearch, NATS, Prometheus, conteneurs siem-init et certs-init)
engine/       workspace Cargo du moteur Rust
rules/        sigma/, correlation/, mappings/ (champs Sigma → ECS)
playbooks/    playbooks SOAR en YAML
dashboards/   saved objects NDJSON, politiques ISM, index templates
datasets/     scripts de téléchargement des jeux publics (données non versionnées)
lab/          conteneurs du lab : victimes, attaquant, firewall (lab-agent : engine/crates)
scripts/      simulate_attacks.sh, chargement des dashboards, vérifications
tests/        detection/ : cas de détection (doit / ne doit pas déclencher) ; samples/ : échantillons de rejeu
docs/         notes de conception
```

## Ajouter une source de logs

Le principe : **une source = un fichier de transformations Vector + ses tests**. Le fichier convertit les logs bruts en ECS. Les sorties (OpenSearch et NATS) sont communes à toutes les sources.

1. **Choisir le transport.** Si la source sait parler syslog, la faire envoyer en RFC 5424 vers `vector:5140` (TCP), sur la source `lab_syslog` qui existe déjà. Sinon, ajouter une source dans `collectors/vector/conf.d/vector.yaml` (`file`, `http_server`, `socket`…).
2. **Créer `collectors/vector/conf.d/<source>.yaml`** avec une transformation `remap` (VRL) qui :
   - renseigne `event.module`, `event.dataset`, `event.kind`, `event.category`, `event.type`, `event.action` et `event.outcome` ;
   - range les champs à leur place ECS (`source.ip`, `user.name`, `process.command_line`…) ;
   - laisse dans `message` la ligne d'origine ;
   - capture le **brut** au début (`raw = .` puis `original = string(raw.message) ?? ""`) et le pose à la fin (`.event.original = original`) : la version ECS, `event.ingested`, la borne de taille et l'empreinte `event.hash` sont ensuite ajoutées par la transformation commune `event_finalize` ([DATA_SCHEMA.md](docs/DATA_SCHEMA.md)).

   Si la source arrive par `lab_syslog`, filtre sur `.appname` dans `linux_parse`, ou ajoute une sortie au `route`.
3. **Brancher la transformation sur les sorties** en l'ajoutant aux `inputs` de `event_finalize` (dans `vector.yaml`), qui alimente OpenSearch et NATS. L'index (`siem-events-<module>-AAAA.MM.JJ`) et le sujet NATS (`events.<module>`) découlent de `event.module`.
4. **Écrire les tests** dans `collectors/vector/tests/<source>_test.yaml`. Il faut au moins un cas qui produit l'événement attendu, et un cas négatif (une ligne voisine qui ne doit **pas** être catégorisée).
5. **Valider :** lancer `./scripts/test_vector.ps1`, puis `docker compose restart vector`.
6. Si la source apporte des champs qui ont besoin d'un type précis (`ip`, `date`, `long`, `wildcard`), les ajouter à `dashboards/index-templates/siem-events.json`, puis relancer `docker compose run --rm siem-init`. Le nouveau mapping s'applique aux index créés **après** cette commande.

## Le moteur de détection (Rust)

Workspace Cargo dans `engine/` :

| Crate | Rôle |
|---|---|
| `siem-core` | Types partagés : l'événement ECS typé (`serde`), l'alerte ECS, les niveaux |
| `siem-sigma` | Chargement des règles, mapping Sigma → ECS, calcul du logsource, évaluation. C'est une façade autour de [`rsigma`](https://github.com/timescale/rsigma) |
| `siem-engine` | Le binaire : consommateur JetStream, écriture `_bulk` dans OpenSearch, publication sur `alerts.<niveau>`, métriques Prometheus |
| `siem-notify` | Notifications : routage, regroupement, Discord, email |
| `siem-soar` | Réponse : playbooks, modes, API de validation, journal, retour arrière |
| `lab-agent` | Agent de réponse compilé dans l'image de la victime : exécute les actions, sans shell |
| `siemctl` | Outil en ligne de commande : rejeu, mise à jour ATT&CK, validation SOAR |

**Garantie « au moins une fois ».** Un lot d'événements n'est acquitté auprès de NATS qu'après l'écriture de ses alertes. En cas d'échec, il est rendu à NATS et retraité. Les identifiants d'alerte sont déterministes (UUID v5 de la règle et de l'événement), donc un retraitement ne crée jamais de doublon.

**Pourquoi `rsigma` ?** Trois crates ont été évaluées sur les règles et les cas de test du dépôt :
- `rsigma` donne les 12 verdicts corrects sur 12. Il accepte les pipelines de mapping au format pySigma et sait évaluer des corrélations.
- `sigma-rust` donne 10 verdicts corrects sur 12 : il ne sait pas tester un champ de type tableau, comme `event.category: ["authentication"]` en ECS.

La version est épinglée (`=0.31.0`) et la crate est isolée derrière `siem-sigma`.

**Développer sur Windows** (Rust 1.100.1, épinglé par `engine/rust-toolchain.toml`) :

```powershell
cd engine; cargo test; cargo clippy --all-targets -- -D warnings; cargo fmt --all -- --check
```

Pour lancer le moteur hors Docker, contre la stack démarrée, il faut d'abord arrêter le conteneur, sinon les deux instances se partageraient les messages :

```powershell
docker compose stop siem-engine
```

Puis, depuis le dossier `engine` :

```powershell
$env:NATS_URL='nats://127.0.0.1:4222'; $env:OPENSEARCH_URL='https://127.0.0.1:9200'; $env:SIEM_RULES_ROOT='..\rules'; $env:LOG_FORMAT='text'; $env:NATS_PASSWORD=(Select-String -Path ..\.env -Pattern '^NATS_ENGINE_PASSWORD=(.*)').Matches.Groups[1].Value; $env:OPENSEARCH_PASSWORD=(Select-String -Path ..\.env -Pattern '^OPENSEARCH_ADMIN_PASSWORD=(.*)').Matches.Groups[1].Value; cargo run -p siem-engine
```

**Vérification de bout en bout :** `./scripts/check_phase2.ps1`.

## Ajouter une règle de détection

1. **Écrire la règle** dans `rules/sigma/<plateforme>/<nom>.yml`, au [format Sigma](https://sigmahq.io/docs/basics/rules.html). Plusieurs champs sont obligatoires ici :
   - `id` : un UUID, qui sert d'identifiant stable aux alertes ;
   - `level` : il donne la sévérité de l'alerte ;
   - `logsource` ;
   - les tags `attack.<tactique>` et `attack.t<numéro>`, qui alimentent `threat.*` dans l'alerte.
2. **Choisir les noms de champs.** Deux possibilités :
   - les champs **Sigma standard** (`CommandLine`, `Image`, `User`…), traduits en ECS par `rules/mappings/ecs.yml`. Si un champ manque dans ce fichier, il faut l'y ajouter ;
   - ou directement des champs **ECS** (`event.outcome`, `source.ip`…), qui traversent le mapping sans être modifiés.
3. **Vérifier que le logsource est calculé.** Le moteur ne compare une règle qu'aux événements dont le logsource est compatible, et ce logsource est calculé avec `rules/mappings/logsources.yml`. Pour un nouveau type de source, il faut y ajouter une entrée.
4. **Écrire les tests** dans `tests/detection/<nom>/` :
   - au moins un `match_*.json`, un événement ECS qui doit déclencher la règle ;
   - au moins un `nomatch_*.json`, un événement proche qui ne doit pas la déclencher.

   **`cargo test` échoue si une règle n'a pas ses deux types de tests.**
5. **Valider et recharger :**

```powershell
cd engine; cargo test -p siem-sigma
```

```powershell
docker compose restart siem-engine
```

Les règles sont montées en lecture seule dans le conteneur : pas besoin de reconstruire l'image.

Si une règle est invalide, n'a pas d'`id`, ou a le même `id` qu'une autre, **le moteur refuse de démarrer.** Une règle perdue sans bruit serait un angle mort. L'erreur se lit avec `docker compose logs siem-engine`.

## Corrélation, ATT&CK et threat intel

### Corrélation avec état (`siem-correlate`)

Les règles de corrélation suivent la [spécification Sigma](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md) et sont rangées dans `rules/sigma/correlation/`. Leur **lecture** est confiée à `rsigma-parser`, qui gère ce format standard. Le **moteur à état**, lui, est écrit dans `siem-correlate` : c'est la partie maison.

| Type | Ce qui est compté, par entité (`group-by`) | Règle du lab |
|---|---|---|
| `event_count` | Le nombre de déclenchements dans la fenêtre | `bruteforce_auth` : 5 échecs d'authentification en 5 min, par `source.ip`, toutes sources confondues |
| `value_count` | Le nombre de valeurs **distinctes** d'un champ | `port_scan_firewall` : 20 ports distincts refusés en 1 min |
| `temporal_ordered` | Des règles vues **dans l'ordre** | `bruteforce_then_success` : un bruteforce **puis** une connexion réussie, en 15 min |
| `temporal` | Des règles vues dans n'importe quel ordre | (disponible) |

Les choix de comportement :

- **Le temps de référence est celui de l'événement** (`@timestamp`). Un rejeu ou un retard de traitement est donc corrélé correctement.
- **Une règle de base reste muette** quand une corrélation la référence avec `generate: false` (la valeur par défaut). C'est le cas de `auth_failure_any`, `auth_success_any` et `firewall_connection_denied` : un échec isolé ne produit pas d'alerte.
- **Une corrélation émet toujours son alerte**, même quand une autre la référence (chaînage). L'alerte « bruteforce » reste utile seule.
- **Un groupe qui vient de se déclencher se tait pendant une fenêtre.** Une attaque qui dure 10 minutes donne deux alertes de bruteforce, et non une tous les 5 échecs.
- **La mémoire est bornée** : au plus `CORRELATION_MAX_GROUPS` groupes (100 000 par défaut), et les fenêtres expirées sont purgées. On le surveille avec les métriques `siem_correlation_groups` et `siem_correlation_groups_dropped`.
- **Limite connue : l'état est en mémoire.** Un redémarrage du moteur repart de zéro. Et si un lot est retraité après un échec d'écriture, ses événements peuvent être comptés deux fois. La phase 7 pourra persister l'état dans NATS KV.

Les scénarios de test sont dans `tests/correlation/<scénario>/` : un fichier `events.json` et un fichier `expect.yml`. Ils incluent des cas négatifs : des échecs trop espacés dans le temps, des échecs venant de 8 IP différentes, et le même port refusé 40 fois.

### MITRE ATT&CK (`siem-attack`)

Chaque alerte reçoit les identifiants, les noms et les URL officiels de ses techniques, sous-techniques et tactiques (champs ECS `threat.*`). Ils viennent du catalogue `rules/attack/enterprise-attack.json` (**ATT&CK v20.1**). Pour régénérer ce catalogue depuis le bundle STIX de MITRE, depuis le dossier `engine` :

```powershell
cargo run -q --release -p siemctl -- attack-update --version 20.1
```

**ATT&CK v20 a réorganisé l'ancienne tactique Defense Evasion :**
- TA0005 s'appelle désormais **Stealth** ;
- la nouvelle tactique **TA0112, Defense Impairment**, regroupe la désactivation des défenses ;
- 149 techniques ont été révoquées. Par exemple, `T1562.008` est devenue `T1685.002`.

Le moteur **traduit automatiquement** les tags anciens des règles communautaires (SigmaHQ) : techniques révoquées et tactiques renommées. En revanche, les règles du dépôt doivent être à jour : un test le vérifie (`cargo test -p siem-attack`).

**Le score de risque** (`event.risk_score`, de 0 à 100) se calcule en partant d'une base qui dépend du niveau de la règle, puis en ajoutant des bonus :

| Facteur | Bonus |
|---|---|
| Une IP de l'alerte est connue comme malveillante | +15 |
| L'alerte vient d'une corrélation | +10 |
| L'alerte touche un actif critique | +10 |

Le total est plafonné à 100. Le modèle et la liste des actifs critiques se règlent dans `rules/attack/risk.yml`. Chaque alerte explique son score dans `siem.risk_factors`.

### Threat intel (`siem-intel`)

| Source | Utilisation | Configuration |
|---|---|---|
| IOC locaux | Sur **chaque événement**, avant les règles Sigma (sans réseau) | `rules/intel/local_iocs.yml` (adresses ou plages CIDR) |
| AbuseIPDB | Sur les **alertes**, avec un quota de 1 000 requêtes par jour réparti par heure | `ABUSEIPDB_API_KEY` dans `.env` ([clé gratuite](https://www.abuseipdb.com/register)) |
| AlienVault OTX | Sur les **alertes** | `OTX_API_KEY` ([clé gratuite](https://otx.alienvault.com/)) |
| MISP | Sur les **alertes** (une instance MISP existante) | `MISP_URL`, `MISP_API_KEY` |

Un fournisseur dont la clé est vide est désactivé. Le lab fonctionne entièrement avec les seuls IOC locaux.

Les verdicts des fournisseurs externes sont mis en **cache** : 24 h pour une IP malveillante, 6 h pour une IP propre. Ce cache alimente aussi la détection des événements suivants. **Aucune adresse privée, de documentation ou de bouclage n'est jamais envoyée à un tiers.**

Un événement dont une IP est connue reçoit les champs `siem.intel.matched_fields` et, en plus de son logsource habituel, le logsource `category: threat_intel`. Deux règles s'en servent : « connexion **réussie** depuis une IP malveillante » et « connexion sortante vers une IP malveillante ».

**Vérification de bout en bout :** `./scripts/check_phase4.ps1`. Le script lance un vrai bruteforce SSH (hydra) qui trouve le mot de passe, un vrai scan de ports, et rejoue les échantillons Windows, AWS et M365.

## Ajouter une corrélation

1. **Vérifier que les règles d'entrée existent** et qu'elles portent un `name:`. Le plus simple est une règle de base `level: informational`, comme celles de `rules/sigma/generic/`.
2. **Écrire la corrélation** dans `rules/sigma/correlation/<nom>.yml`, avec :
   - un bloc `correlation:` qui précise `type`, `rules`, `group-by`, `timespan` et `condition` (le seuil, plus `field` pour `value_count`) ;
   - un `id`, un `level` et des tags ATT&CK.

   Le moteur **refuse de démarrer** si la corrélation référence une règle inconnue ou utilise un type qu'il ne sait pas évaluer (`value_sum`, `aliases`…).
3. **Ajouter au moins un scénario positif et un scénario négatif** dans `tests/correlation/<scénario>/` : un fichier `events.json` (des événements ECS horodatés) et un fichier `expect.yml` (le nombre d'alertes attendu par corrélation).
4. **Valider, puis recharger le moteur.** Depuis le dossier `engine` :

```powershell
cargo test -p siem-correlate
```

Puis, depuis la racine du dépôt :

```powershell
docker compose restart siem-engine
```

## Notifications et dashboards

### Notifications (`siem-notify`)

Ce service est séparé du moteur : une panne de Discord ou un serveur SMTP lent ne ralentit jamais la détection. Il consomme les alertes sur NATS avec son propre compte, qui ne peut que lire.

Trois leviers contre la **fatigue d'alerte** :

| Levier | Réglage (`.env`) | Effet |
|---|---|---|
| **Routage par niveau** | `NOTIFY_MIN_LEVEL=medium`, `EMAIL_MIN_LEVEL=high` | Les alertes `low` et `informational` restent dans OpenSearch, sans notification |
| **Déduplication** | (automatique) | Une alerte redistribuée par NATS (même identifiant) n'est notifiée qu'une fois |
| **Regroupement** | `NOTIFY_GROUP_WAIT_SECS=15`, `NOTIFY_GROUP_INTERVAL_SECS=600` | Les alertes d'une même règle et d'une même entité (IP, utilisateur, hôte) forment un groupe. La première notification part après 15 s, puis **au plus une mise à jour toutes les 10 min** (« +N occurrences ») |

Les canaux :

- **Journal** : toujours actif. `docker compose logs siem-notify` montre chaque notification.
- **Discord** : renseigner `DISCORD_WEBHOOK_URL` dans `.env`. Le webhook se crée dans *Paramètres du salon > Intégrations > Webhooks*. Il faut ensuite appliquer la modification :

  ```powershell
  docker compose up -d siem-notify
  ```

  Le message affiche un titre coloré selon le niveau, puis l'entité, le score de risque et son explication, ATT&CK, la threat intel, la période et un lien vers le dashboard. Les valeurs venant de l'attaquant (nom d'utilisateur, ligne de commande…) sont **échappées**, et les mentions (`@everyone`) sont **désactivées**.
- **Email** : par défaut, il part vers le serveur SMTP du lab, **Mailpit** (http://localhost:8025). Aucun email ne sort du lab. Pour un vrai serveur, régler `SMTP_URL` (par exemple `smtp://utilisateur:motdepasse@hote:587?tls=required`) et `ALERT_EMAIL_TO`.

**Limite connue** : le regroupement est tenu en mémoire. Un redémarrage de `siem-notify` peut donc renvoyer une notification pour un groupe déjà signalé.

### Dashboards (OpenSearch Dashboards, http://localhost:5601)

| Dashboard | Contenu |
|---|---|
| **SIEM — Vue d'ensemble** | Compteurs d'alertes et d'événements, risque max, alertes dans le temps par niveau, événements par source, règles les plus déclenchées, dernières alertes |
| **SIEM — Carte ATT&CK** | Carte de chaleur tactique × technique (Vega), tableau des techniques, répartition par tactique |
| **SIEM — Entités à risque** | IP, utilisateurs et hôtes classés par **risque cumulé** (somme de `event.risk_score`) |
| **SIEM — Santé de la pipeline** | **Dernier événement reçu par source** (une source qui s'est tue saute aux yeux), débit du moteur, retard de consommation NATS, groupes de corrélation |

Les dashboards sont gérés **« as code »** :
- le générateur `dashboards/build_dashboards.ps1` produit le fichier `dashboards/saved-objects/siem-dashboards.ndjson` ;
- ces deux fichiers sont versionnés ;
- le service `dashboards-init` importe le fichier au démarrage (l'import écrase la version précédente).

Pour **modifier un dashboard** :
1. éditer le générateur (pas le NDJSON, illisible à la main) ;
2. régénérer le NDJSON :

   ```powershell
   ./dashboards/build_dashboards.ps1
   ```

3. importer la nouvelle version :

   ```powershell
   docker compose run --rm dashboards-init
   ```

Une modification faite à la souris dans l'interface est **écrasée** au prochain import. Pour la conserver, il faut l'exporter (*Gestion de la stack > Objets enregistrés*), puis la reporter dans le générateur.

**Vérification de bout en bout** : `./scripts/check_phase5.ps1`. Le script contrôle le regroupement, le routage par niveau, les emails, l'import des dashboards, et vérifie que **chaque champ utilisé par une visualisation existe et peut être agrégé**.

## Réponse automatisée (SOAR)

Le service `siem-soar` lit les alertes sur NATS, avec son propre compte en lecture seule. Pour chaque alerte, il cherche les playbooks qui la concernent et **propose** leurs actions. Une action n'est exécutée que par un **agent** installé sur la machine visée : `lab-agent`, sur `victim-linux`.

### Les trois modes

| Mode | Ce qui se passe |
|---|---|
| `dry-run` | Rien n'est exécuté. L'action est journalisée avec le statut `simulated` (« aurait pu bloquer… ») |
| `approval` | L'action attend la décision d'un analyste (`pending_approval`). Sans décision dans le délai `SOAR_APPROVAL_TTL_SECS` (1 h), elle expire |
| `auto` | L'action est exécutée immédiatement, sauf une action **sensible** (isolement), qui exige toujours deux approbations |

Le **mode effectif** d'une action est le **plus prudent** des deux réglages : celui du playbook et le plafond global `SOAR_MAX_MODE` de `.env`. Ce plafond vaut `dry-run` par défaut : **tant qu'on n'y touche pas, rien n'est jamais exécuté**, quel que soit le mode écrit dans les playbooks. Le plafond s'applique aussi au moment de l'approbation : une action proposée en `approval` ne peut plus être exécutée si le plafond est redescendu à `dry-run`.

Pour essayer le mode `approval` sans modifier `.env`, le temps d'une session PowerShell :

```powershell
$env:SOAR_MAX_MODE = 'approval'; docker compose up -d siem-soar
```

Et pour revenir au réglage de `.env` :

```powershell
Remove-Item env:SOAR_MAX_MODE; docker compose up -d siem-soar
```

### Les actions du lab

| Action (`type`) | Effet sur `victim-linux` | Retour arrière |
|---|---|---|
| `block_ip` | L'IP est ajoutée au set `blocklist4` du firewall, **avec une expiration** (`duration`, 1 h par défaut, entre 1 min et 7 jours) | L'IP est retirée du set |
| `disable_account` | Compte local : verrouillé (`usermod -L`), et ses sessions sont fermées. Compte de l'**annuaire simulé** (`administrator`, `bob`, `svc-backup2`, `dev-alice`) : marqué désactivé, comme dans un AD | Compte réactivé |
| `isolate_host` | **Quarantaine nftables** : tout le trafic est coupé, sessions établies comprises, **sauf** le canal de gestion (le SOAR, pour lever l'isolement) et l'envoi des logs vers Vector | Table de quarantaine supprimée |

**Ce que l'agent refuse, même avec le bon jeton** : bloquer l'IP de Vector, du SOAR ou de `127.0.0.1` ; désactiver `root` ; recevoir un ordre d'une autre adresse que celle de `siem-soar`. Les cibles (IP, nom de compte) sont validées par le SOAR, puis une seconde fois par l'agent, et les commandes sont lancées **sans shell** : une alerte forgée ne peut pas injecter de commande. Chaque action est inscrite dans le syslog de la victime, donc dans le SIEM.

### Valider une action

Chaque personne a **son compte** (lot 4) : la décision est signée par l'identité authentifiée et inscrite dans un **journal d'audit chaîné**. Détails : [docs/SOAR.md](docs/SOAR.md).

Créer un compte, depuis le dossier `engine` (mot de passe demandé sans écho, jeton d'API affiché une seule fois) :

```powershell
cargo run -q -p siemctl -- user add alice --role responder
```

- **Dans le navigateur** : http://localhost:9104 (siem-api, section « Actions de réponse »), page de connexion, puis boutons *Approuver*, *Refuser* ou *Retour arrière* selon le statut et le rôle. Un `viewer` voit les actions sans pouvoir décider.
- **En ligne de commande**, avec le jeton personnel :

```powershell
$env:SIEM_API_TOKEN = '<jeton>'; cargo run -q -p siemctl -- soar list --status pending_approval
```

```powershell
cargo run -q -p siemctl -- soar approve <id>
```

Les autres sous-commandes sont `show <id>` (l'action et son historique), `reject <id>` et `rollback <id>`.

**Isolement d'un hôte (quatre yeux)** : `isolate_host` exige les approbations de **deux personnes distinctes** ; la première laisse l'action en attente (« 1/2 »), et la même personne ne peut pas approuver deux fois.

**Journal d'audit** : connexions, refus et décisions, dans l'index `siem-audit`, chaînés par SHA-256. Vérification :

```powershell
cargo run -q -p siemctl -- audit verify
```

**Le journal** est l'index OpenSearch `siem-soar-actions` : un document par action, avec son historique complet (proposée, approuvée par…, exécutée, défaite). C'est la source de vérité : une action en attente survit au redémarrage du service. L'identifiant d'une action dérive du playbook et de l'alerte : une alerte livrée deux fois par NATS ne propose pas deux fois la même action.

**Vérification de bout en bout** : `./scripts/check_phase6.ps1`. Le script vérifie d'abord le `dry-run`, puis passe **temporairement** en `approval`. Il lance un vrai bruteforce avec hydra et approuve le blocage et la désactivation proposés. Il constate leurs effets (port SSH filtré, compte verrouillé), puis les défait. Il fait ensuite de même avec l'isolement d'hôte, en vérifiant que les logs arrivent toujours pendant la quarantaine. Il revient enfin en `dry-run` et contrôle que **rien ne reste appliqué**. Il faut **15 minutes entre deux exécutions**, le délai de silence des corrélations de bruteforce.

## Ajouter un playbook

1. **Écrire le playbook** dans `playbooks/<id>.yml` :

```yaml
id: block-bruteforce-source            # unique ; sert à calculer l'identifiant des actions
name: Bloquer l'IP source d'un bruteforce
description: ...
enabled: true
mode: approval                         # dry-run | approval | auto (plafonné par SOAR_MAX_MODE)
trigger:
  rules:                               # name: ou id: de règles Sigma ou de corrélations
    - bruteforce_auth
    - bruteforce_then_success
  min_level: medium                    # facultatif
  conditions:                          # facultatif : champ de l'alerte -> valeurs acceptées
    host.name: [victim-linux]
actions:
  - type: block_ip                     # block_ip | disable_account | isolate_host
    agent: victim-linux                # un agent déclaré dans SOAR_AGENTS
    target_field: source.ip            # champ de l'alerte qui donne la cible
    duration: 1h                       # block_ip seulement : s, m, h ou d
```

   Un champ inconnu (une faute de frappe comme `targetfield`) est **refusé**, ainsi qu'une règle ou un agent qui n'existe pas. `isolate_host` vise toujours l'hôte de l'alerte (`host.name`), qui doit être celui de l'agent.
2. **Recharger le SOAR** : `docker compose restart siem-soar`. Les logs listent chaque playbook avec son mode effectif :

```powershell
docker compose logs siem-soar | Select-String 'playbook chargé'
```

3. **Le tester en `dry-run`** : déclencher l'alerte, puis lire `cargo run -q -p siemctl -- soar list`. L'action apparaît avec le statut `simulated`. Si la cible est invalide (champ absent de l'alerte), l'action apparaît en `failed` avec la raison.

Une **nouvelle sorte d'action** demande deux modifications : l'agent (`engine/crates/lab-agent`, une route et sa commande inverse) et `ActionKind` dans `siem-soar`.

## Triage des alertes (siem-api)

Le service `siem-api` (http://localhost:9104) tient l'**état de travail** de chaque alerte dans PostgreSQL : statut (`new`, `acknowledged`, `in_progress`, `closed`), verdict à la clôture (`true_positive`, `false_positive`, `benign`) et assignation. Les alertes y arrivent seules, depuis NATS. Il faut le rôle `analyst` pour trier, `responder` pour décider des actions de réponse ; un `viewer` ne fait que lire.

- Deux analystes qui modifient la même alerte en même temps : la seconde demande reçoit 409 (« modifiée entre-temps ») au lieu d'écraser la première.
- Chaque changement est inscrit dans un journal d'audit chaîné **en base**, dans la même transaction. La base refuse toute modification ou suppression du journal.
- Le statut est recopié dans le document d'alerte (`siem.workflow.*`), pour filtrer dans les dashboards. Une recopie en échec est reprise chaque minute ; l'alerte `SiemRecopieStatutEnEchec` signale un retard qui dure.
- **Actions de réponse (lot 6b)** : la même page liste les actions proposées par le SOAR ; un `responder` les approuve, refuse ou défait. `siem-api` inscrit la demande au journal avant de la transmettre au SOAR, dont l'API n'accepte plus que `siem-api` (TLS mutuel).
- Recherche bornée dans les événements et les alertes : `GET /api/search` (7 jours et 100 résultats au plus).

Détails, contrat OpenAPI et droits : [docs/API.md](docs/API.md). Vérification de bout en bout : `./scripts/check_api.ps1`.

## Incidents

Les alertes graves sont regroupées **automatiquement** en incidents (même adresse source ou même hôte, sur une fenêtre de 60 min ; règles dans `config/incidents/grouping.yml`). Un bruteforce SSH donne ainsi un incident qui réunit l'alerte « bruteforce » et la « connexion réussie après bruteforce ». Dans la section **Incidents** de http://localhost:9104, un `analyst` fait avancer l'incident (open → triage → investigating → containment → eradication → recovery → post_incident → closed, motif obligatoire pour clore), commente, ajoute des tâches et des preuves (empreinte SHA-256, ajout seul), puis télécharge le rapport Markdown. MTTA et MTTR sont calculés sur les incidents traités.

Détails : [docs/INCIDENT_MANAGEMENT.md](docs/INCIDENT_MANAGEMENT.md). Vérification de bout en bout : `./scripts/check_incidents.ps1`.

## Sauvegardes et alertes d'exploitation

- **Sauvegardes** : un snapshot des index `siem-*` chaque nuit (03:00 UTC) dans le volume `snapshots`, et un `pg_dump` quotidien de PostgreSQL (service `pg-backup`, volume `pg-backups`), 14 jours conservés. À la demande : `./scripts/backup.ps1` (les deux) ; restauration **sans rien écraser** : `./scripts/restore.ps1 -Snapshot <nom>` et `./scripts/restore_postgres.ps1 -Dump <fichier>`. Vérification complète : `./scripts/check_backup.ps1`.
- **Alertes d'exploitation** : 15 règles Prometheus (service injoignable, moteur arrêté, stream presque plein, latence, échecs d'écriture ou de notification, capteur muet…), envoyées par `siem-notify` sur les canaux habituels, au déclenchement puis à la résolution. Liste en cours : http://localhost:9090/alerts.

Détails, copie hors du poste et liste des alertes : [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Tests et durcissement

### Les tests

Les contrôles automatiques (tests, lint, Vector, audit des dépendances, secrets, scan des images) tournent aussi en **intégration continue** à chaque push : voir [docs/TESTING.md](docs/TESTING.md). Politique de sécurité : [SECURITY.md](SECURITY.md) ; contribution : [CONTRIBUTING.md](CONTRIBUTING.md).

Depuis le dossier `engine` :

```powershell
cargo test
```

| Niveau | Où | Ce qui est garanti |
|---|---|---|
| Règles de détection | `tests/detection/<règle>/match_*.json`, `nomatch_*.json` | **Chaque** règle a au moins un événement qui la déclenche et un qui ne doit pas. Une règle ajoutée sans ses deux cas fait échouer `cargo test` |
| Fonctionnalités Sigma | `engine/crates/siem-sigma/tests/sigma_features.rs` | Chaque **type** de détection, isolément : valeur exacte, listes, jokers, `contains`, `startswith`, `endswith`, `contains\|all`, `re`, `cidr`, `base64offset`, `gt`, champ tableau, `null`, `and not`, `1 of`, `all of`, parenthèses, logsource |
| Corrélations | `tests/correlation/<scénario>/` | **Chaque** corrélation a un scénario où elle se déclenche et un où elle reste muette (fenêtre glissante, entité distincte, ordre de la séquence…) |
| Moteurs internes | tests unitaires de chaque crate | Fenêtres, silence après déclenchement, chaînage, risque, ATT&CK, threat intel (serveurs simulés), notifications, playbooks, agent |
| Normalisation | `collectors/vector/tests/` | Chaque parseur produit l'ECS attendu (`./scripts/test_vector.ps1`) |

`cargo clippy --all-targets -- -D warnings` et `cargo fmt --check` ne doivent rien signaler.

### Simuler des attaques

```powershell
bash scripts/simulate_attacks.sh
```

Le script s'inspire d'[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) : un test court par technique ATT&CK, puis le résumé des alertes produites.

| Scénario | Technique | Méthode |
|---|---|---|
| `bruteforce` | T1110.001 | **Réel** : hydra, de l'attaquant vers `victim-linux` |
| `portscan` | T1046 | **Réel** : nmap |
| `powershell` | T1059.001 | Rejeu Sysmon : PowerShell `-Enc` |
| `ad-account` | T1136.002 | Rejeu Security 4720 |
| `malicious-ip` | T1078 | Rejeu : échecs puis succès depuis une IP d'IOC |
| `cloudtrail` | T1685.002 | Rejeu CloudTrail : `StopLogging`, `DeleteTrail` |

On peut n'en lancer que certains : `bash scripts/simulate_attacks.sh portscan cloudtrail`. **Aucune cible n'est paramétrable.** Avant de commencer, le script vérifie le label `siem.lab=true` de l'attaquant et de la victime, ainsi que le caractère `internal` du réseau `siem-lab`. Il ne demande que `bash` (Git Bash sous Windows) et `docker` : `curl` et `jq` viennent de l'image `siem-lab/init`.

### TLS : une autorité de certification pour le lab

Le service `certs-init` crée au premier démarrage une **CA du lab** et les certificats d'OpenSearch, puis (lot 3) ceux du TLS interne, dans le volume Docker `certs`. Il les renouvelle seul lorsqu'il reste moins de 30 jours de validité. **Aucune clé privée n'est dans git**, et chaque service ne monte que ce dont il a besoin :

| Sous-dossier du volume | Contenu | Monté par |
|---|---|---|
| `public/` | Certificat de la CA | Vector, moteur, SOAR, Dashboards (pour **vérifier** OpenSearch) |
| `opensearch/` | Certificat et clé du nœud | OpenSearch |
| `admin/` | Certificat du super-administrateur ; aussi client NATS de l'initialisation | `siem-init` seulement |
| `nats/` | Certificat serveur NATS | NATS |
| `vector/` | Certificat serveur de l'entrée de rejeu, certificat client NATS | Vector |
| `engine/`, `notify/`, `soar/` | Certificat client de chaque service (identité = nom du service dans le `subjectAltName`) | Le service concerné (UID 10001) |
| `lab-agent/` | Certificat serveur de l'agent | `victim-linux` |
| `private/` | Clé de la CA | `certs-init` seulement |

**TLS mutuel interne (lot 3, [ADR-0007](docs/adr/0007-mtls-interne.md))** :

| Canal | Avant | Maintenant |
|---|---|---|
| Services → NATS | En clair, mot de passe | TLS 1.3, certificat client **exigé** (`verify: true`) **et** mot de passe |
| SOAR → `lab-agent` (réseau du lab, où se trouve l'attaquant) | HTTP, jeton + filtrage d'adresse | HTTPS, certificat client de la CA du lab portant l'identité `siem-soar`, **puis** jeton et filtrage d'adresse |
| `siemctl` / `simulate_attacks.sh` → rejeu Vector | HTTP, mot de passe | HTTPS (certificat de Vector vérifié), mot de passe |

Sans certificat client, l'agent ferme la connexion pendant la poignée de main TLS : le jeton n'est même pas lu. Un certificat du lab au nom d'un autre service (moteur, Vector…) est refusé aussi. Les certificats sont lus au démarrage des services : après un renouvellement par `certs-init`, redémarrer la pile.

Les certificats de démo d'OpenSearch (`DISABLE_INSTALL_DEMO_CONFIG=true`) et toutes les options « ne pas vérifier le certificat » ont disparu. Pour interroger l'API depuis Windows en vérifiant le certificat :

```powershell
docker compose cp opensearch:/usr/share/opensearch/config/certs/ca.crt ./lab-ca.crt
```

```powershell
curl.exe --cacert lab-ca.crt -u admin https://localhost:9200/_cluster/health
```

(`lab-ca.crt` est ignoré par git.)

### Comptes OpenSearch

| Compte | Utilisé par | Droits |
|---|---|---|
| `admin` | Toi (Dashboards, scripts de vérification) | Tous |
| `siem-vector` | Vector | Écrire dans `siem-events-*` |
| `siem-engine` | Moteur | Écrire dans `siem-alerts-*` et `siem-health-*` |
| `siem-soar` | SOAR | Lire et écrire `siem-soar-actions` |
| `kibanaserver` | Serveur Dashboards | Rôle `kibana_server`. Le nom est imposé par OpenSearch, mais le mot de passe de démo (public) est remplacé par `OPENSEARCH_DASHBOARDS_PASSWORD` |
| (certificat `siem-admin`) | `siem-init` | Super-administrateur : seul à pouvoir modifier les comptes réservés |
| (comptes nominatifs, lot 4) | Analystes, via Dashboards | `soc_analyst` : lecture des données du SIEM ; `soc_engineer` : idem + journal d'audit. Création : `./scripts/add_os_user.ps1 -Name alice -Role soc_analyst` |

`siem-init` crée ces comptes à chaque démarrage (c'est idempotent) et **supprime les autres comptes de la configuration de démo** (`readall`, `logstash`, `kibanaro`…), dont les mots de passe sont publics. Si Vector était compromis, il ne pourrait donc ni forger d'alertes, ni lire les comptes, ni supprimer d'index.

### Conteneurs durcis

| Services | Mesures |
|---|---|
| `siem-engine`, `siem-notify`, `siem-soar` | Utilisateur **non root** (UID 10001, fichiers système en lecture seule pour lui), **aucune capacité Linux** (`cap_drop: ALL`), pas d'élévation de privilèges (`no-new-privileges`) |
| `prometheus`, `mailpit` | Aucune capacité, pas d'élévation |
| `opensearch`, `opensearch-dashboards`, `nats`, `vector` | Pas d'élévation |
| Tous | Ports liés à `127.0.0.1`, mémoire plafonnée, journaux Docker limités à 30 Mo |

**Vérification de bout en bout** : `./scripts/check_phase7.ps1`. Le script lance les tests, vérifie la chaîne de certificats, refuse les identifiants de démo, teste les droits de chaque compte et l'écriture dans les conteneurs. Il cherche aussi chaque secret de `.env` dans les fichiers versionnés, puis relance deux attaques.

### Limites connues

- **Syslog du lab → Vector reste en clair** (TCP et UDP 5140, réseau du lab) : nginx n'émet qu'en UDP. L'attaquant du lab peut lire ces logs et en injecter de faux (DEBT-11).
- **L'état des corrélations est persisté dans NATS KV** (lot 8) : un redémarrage du moteur reprend les fenêtres en cours. Les regroupements de notifications de `siem-notify` restent en mémoire. Détails : [docs/CORRELATION_ENGINE.md](docs/CORRELATION_ENGINE.md), [docs/RISK_ENGINE.md](docs/RISK_ENGINE.md).
- **Le compte OpenSearch `admin`** reste utilisé par les scripts d'administration ; les analystes ont des comptes nominatifs (`soc_analyst`, `soc_engineer`). Les comptes sont locaux : un annuaire (OIDC, LDAP) viendra en option (ADR-0006).
- **Journal d'audit** : il fait foi dans PostgreSQL (ajout seul garanti par la base). L'ancien index `siem-audit` (lots 4 à 6a) est figé ; sa tête de chaîne n'est pas encore exportée vers un stockage séparé (DEBT-15).
- **Le lab tourne sur une seule machine** : pas de réplique OpenSearch, pas de haute disponibilité. Les snapshots sont sur le même disque : pour se protéger d'une panne de disque, copier le volume ailleurs (voir docs/DEPLOYMENT.md).

## Dépannage

| Symptôme | Cause probable | Solution |
|---|---|---|
| `failed to connect to the docker API … dockerDesktopLinuxEngine` | Docker Desktop n'est pas lancé | Lancer Docker Desktop et attendre que son icône soit verte |
| OpenSearch redémarre en boucle, avec `max virtual memory areas vm.max_map_count [65530] is too low` dans les logs | Réglage du noyau de la VM WSL2 | `wsl -d docker-desktop sysctl -w vm.max_map_count=262144` (Docker Desktop récent le règle déjà) |
| OpenSearch s'arrête avec le code 137 | Mémoire insuffisante (OOM) | Baisser `OPENSEARCH_HEAP` ou augmenter la RAM de WSL dans `%USERPROFILE%\.wslconfig` |
| `password … is weak` au premier démarrage | Mot de passe admin trop simple | Le renforcer dans `.env`, puis lancer `docker compose down -v` (cela **efface les données**) et `up -d` |
| `required variable … is missing` | Le fichier `.env` est absent ou incomplet | `Copy-Item .env.example .env`, puis remplir les valeurs |
| Vector : `authorization violation` (NATS) ou erreur 401 (OpenSearch) alors que le mot de passe est bon | Depuis la version 0.63, Vector **n'interpole plus** `${VAR}` par défaut : il envoie la chaîne littérale | Utiliser les secrets : `SECRET[docker.<nom>]`, avec un `secrets:` Compose (déjà en place ici) |
| `siemctl replay` : `401 Unauthorized` | Mot de passe du point d'entrée de rejeu incorrect | Vérifier `REPLAY_PASSWORD` dans `.env` (le service `vector` doit avoir été recréé après un changement) |
| Une transformation Vector passe `test_vector.ps1`, mais Vector refuse de démarrer | `vector test` ne compile que les transformations exercées par un test | `docker compose run --rm --no-deps --entrypoint vector vector validate --no-environment '/etc/vector/conf.d/*.yaml'` |
| `nmap --script …` ne produit aucun résultat de script | Sous Alpine, les scripts NSE sont dans des paquets séparés | Ils sont installés dans l'image `attacker` (`nmap-scripts`, `nmap-nselibs`) : `docker compose build attacker` |
| Suricata consomme beaucoup de mémoire | Les règles ET Open sont chargées en mémoire, et il crée un thread par cœur par défaut | `detect.profile=low` et `af-packet.0.threads=2` (déjà en place) ; pour mettre à jour les règles : `docker compose build suricata` |
| `lab-firewall` : `Could not nice process` ou `scheduler configuration failed` | ulogd tente d'augmenter sa priorité, ce que le conteneur refuse | Sans conséquence : la journalisation fonctionne |
| `vector` ne démarre pas : `service "siem-init" didn't complete successfully` | L'initialisation a échoué | `docker compose logs siem-init`, puis relancer `docker compose run --rm siem-init` (sans risque, il est idempotent) |
| `auditctl : Operation not permitted` dans un conteneur | Restriction du noyau (namespace PID initial) sous Docker Desktop | Normal : auditd est rejoué (voir « Le lab »). Utiliser une vraie VM pour un auditd réel |
| Un champ est de type `keyword` au lieu de `ip` ou `date` | L'index existait avant la mise à jour du template | Le template ne s'applique qu'aux nouveaux index : attendre l'index du lendemain, ou supprimer l'index du jour (données de lab) |
| Les logs de la victime n'arrivent plus ; `/var/log/syslog` de la victime contient `cannot resolve hostname 'vector'` | Le DNS interne de Docker (127.0.0.11) repose sur des règles netfilter dans l'espace réseau du conteneur. Un `flush ruleset` les efface | Le firewall du lab ne touche que **sa** table (`lab_fw`). Si les règles de Docker ont été effacées : `docker compose up -d --force-recreate victim-linux victim-web lab-firewall suricata` |
| Une alerte n'est pas notifiée | Son niveau est sous `NOTIFY_MIN_LEVEL`, ou son groupe a déjà été notifié il y a moins de `NOTIFY_GROUP_INTERVAL_SECS` | C'est voulu (anti-fatigue). L'alerte est dans OpenSearch ; le compteur `siem_notify_alerts_total` montre `below_threshold` et `grouped` |
| Discord : `HTTP 404` ou `401` dans `docker compose logs siem-notify` | Webhook supprimé ou mal copié | Recréer le webhook, mettre à jour `DISCORD_WEBHOOK_URL`, puis `docker compose up -d siem-notify` |
| Un dashboard affiche « aucun résultat » ou une erreur de champ | Index créé avant une mise à jour du template, ou champ renommé | `./scripts/check_phase5.ps1` signale le champ fautif (vérification `_field_caps`) |
| Accents cassés en lisant une API depuis Windows PowerShell 5.1 | Réponse JSON sans `charset` : PowerShell suppose ISO-8859-1 | Décoder explicitement en UTF-8 (voir `Get-Mailpit` dans `check_phase5.ps1`). Les emails eux-mêmes sont bien encodés |
| Un tag ATT&CK de règle est signalé « révoquée » ou « renommée » dans les logs du moteur | La règle a été écrite pour une version antérieure d'ATT&CK | Le moteur traduit le tag automatiquement. Pour une règle du dépôt, mettre le tag à jour (`cargo test -p siem-attack` liste ceux à corriger) |
| Une corrélation ne se déclenche jamais | Un champ `group-by` est absent des événements, ou les règles d'entrée sont mal nommées | Écrire un scénario dans `tests/correlation/`, puis `cargo test -p siem-correlate` |
| Les fournisseurs de threat intel ne sont pas interrogés | La clé est vide, le quota est atteint, ou l'IP est privée ou de documentation (jamais envoyée) | Lire les logs `enrichissements chargés` au démarrage et les métriques `siem_intel_*` |
| `siem-engine` redémarre en boucle | Règle invalide, sans `id` ou en double, ou secret manquant | `docker compose logs siem-engine` : l'erreur nomme le fichier en cause |
| Une règle ne se déclenche jamais | Logsource non calculé, ou champ non mappé vers ECS | Ajouter un `tests/detection/<règle>/match_*.json` qui reproduit l'événement réel, puis `cargo test -p siem-sigma` ; vérifier `logsources.yml` et `ecs.yml` |
| `cargo` : `can't find crate for std` ou `cargo.exe … not applicable` | Toolchain Rust incomplète (installation interrompue) | `rustup toolchain uninstall stable`, puis `rustup toolchain install stable` |
| Après une mise à jour : `définir OPENSEARCH_VECTOR_PASSWORD dans .env` (ou une autre clé) | `.env` ne contient pas les clés ajoutées par la nouvelle version | `./scripts/init_env.ps1` (ajoute les clés manquantes sans toucher aux autres), puis `docker compose up -d` |
| Vector, le moteur ou le SOAR : `401 Unauthorized` vers OpenSearch | Compte de service absent : `siem-init` n'a pas tourné, ou un mot de passe a changé dans `.env` | `docker compose run --rm siem-init`, puis `docker compose up -d` |
| `certificate verify failed`, `unknown ca` ou `self signed certificate` | Le volume `certs` a été recréé (nouvelle CA) mais un service garde l'ancienne | `docker compose up -d --force-recreate` ; en dernier recours, supprimer le volume `siem-lab_certs` puis `docker compose up -d` (une nouvelle CA est émise) |
| Un service démarre puis échoue : `lecture de /run/secrets/... : No such file or directory`, après l'ajout de `read_only: true` | Compose **copie** les secrets « environment: » dans le conteneur, ce qu'un système de fichiers en lecture seule interdit | Ne pas mettre `read_only` sur ces services (voir « Conteneurs durcis »), ou passer à des secrets `file:` || Des événements n'arrivent pas | Rupture quelque part dans la chaîne | `docker compose logs vector` ; `docker compose exec victim-linux tail /var/log/syslog` ; http://localhost:8222/jsz |
| Une alerte ne produit aucune action SOAR | Aucun playbook ne correspond (règle, niveau, conditions), ou l'alerte date d'avant le premier démarrage de `siem-soar` (seules les nouvelles alertes sont traitées) | `docker compose logs siem-soar` : la liste des playbooks chargés et les actions proposées |
| Les actions restent en `simulated` | `SOAR_MAX_MODE=dry-run` : c'est le réglage par défaut voulu | Passer temporairement en `approval` (voir « Réponse automatisée ») |
| Action en `failed` : `agent : HTTP 403 : adresse source non autorisée` | `siem-soar` a été recréé et a changé d'adresse IP | L'agent la re-résout automatiquement ; refaire l'action. Si cela persiste : `docker compose restart victim-linux` |
| La victime est restée en quarantaine (SOAR arrêté, journal perdu…) | Le canal de gestion est coupé ou l'action n'est plus dans le journal | Levée manuelle (accès direct au lab) : `docker compose exec victim-linux nft delete table inet lab_quarantine` |
| `siem-soar` redémarre en boucle : `règle inconnue` ou `agent inconnu` | Un playbook référence une règle ou un agent qui n'existe pas | Corriger le playbook ; l'erreur nomme le fichier en cause |

## Licences tierces

Les règles issues de [SigmaHQ](https://github.com/SigmaHQ/sigma) sont sous licence [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). L'attribution est conservée dans chaque règle.
