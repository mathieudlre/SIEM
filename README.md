| 15 | Vue « En direct » : activité des capteurs et alertes actualisée toutes les 5 s, sources les plus actives, bandeau à l'ouverture d'un incident (`GET /api/live`, borné) | ✅ |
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
| 9 | Couverture ATT&CK générée (`siemctl coverage`, couche ATT&CK Navigator), cycle de vie `status` des règles, mesures reproductibles (`siemctl bench evaluate` et `bench load`, premiers résultats mesurés), masquage des notifications, README allégé | ✅ |
| 10 | Détections statistiques déterministes (`new_term`, `spike`) sur règles Sigma d'entrée, état persisté ; faux positifs du bruit bénin ramenés de 55 à 0 (précision 39,6 % → 100 %, rappel 100 %) | ✅ |
| 11 | UEBA (profil `ai`, optionnel) : service Python `siem-ai`, agrégats horaires d'authentification par compte, PyOD ECOD, anomalies publiées comme événements puis transformées en alertes `low` expliquées par une règle Sigma ; évaluation synthétique : précision 94,7 %, rappel 75,0 % | ✅ |
| 12a | Assistant SOC (profil `ai`) : résumé d'alerte ou d'incident par un modèle local (Ollama, `qwen3:4b`), contexte construit en lecture seule par `siem-api`, réponse vérifiée (schéma, citations, ancrage), tracée et sans aucun effet ; évaluation face à 20 injections de prompt | ✅ |
| 12b | Priorisation des alertes ouvertes par la précision passée de chaque règle (calcul déterministe et expliqué) ; recherche en langage naturel : le modèle propose un plan vérifié, `siem-api` lance la recherche bornée ; fournisseur distant optionnel, désactivé par défaut, avec pseudonymisation | ✅ |
| 13a | Cloud et DevSecOps : Grafana provisionné (profil `observability`, tableau de bord d'exploitation versionné), SBOM CycloneDX en artefacts de CI, manifestes Kubernetes durcis de démonstration (Pod Security « restricted », NetworkPolicies, règles en ConfigMaps) | ✅ |
| 13b | Inventaire des actifs versionné (criticité, responsable) pondérant la priorité de tri ; rapport SOC périodique (période et sections au choix, JSON ou Markdown) | ✅ |
| 14 | Interface SOC refondue : navigation par sections, indicateurs clés exacts, pastilles de sévérité, panneau de détail, vues Recherche et Actifs et rapports, thèmes sombre et clair, écrans étroits ; sans ressource externe, CSP stricte | ✅ |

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
| ollama (profil `ai`) | 6 Go, 8 CPU | lot 12 | ≈ 3,9 Gio avec `qwen3:4b` chargé (gardé 30 min après un appel) ; image ≈ 8,6 Go |
| siem-ai (Python, profil `ai`) | 512 Mo, 1 CPU | lot 11 | ~253 Mo mesurés au repos après une passe (2026-12-20) ; image ~975 Mo (numpy, scipy, scikit-learn, PyOD) |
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
ai/           service UEBA en Python (siem-ai, profil Compose « ai »)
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

## Le moteur de détection

Règles **Sigma** standard (détection et corrélation) appliquées aux événements ECS, corrélation à état persistée dans NATS KV, MITRE ATT&CK officiel, threat intel (IOC locaux avec expiration, AbuseIPDB, OTX, MISP en option, dans un budget de temps), score de risque expliqué et risque cumulé par entité (RBA). Chaque règle a ses cas de test, et la couverture ATT&CK est générée.

- Fonctionnement, ajout d'une règle ou d'une corrélation : [docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md)
- Corrélation, état persistant, IOC : [docs/CORRELATION_ENGINE.md](docs/CORRELATION_ENGINE.md) ; risque : [docs/RISK_ENGINE.md](docs/RISK_ENGINE.md)
- Couverture ATT&CK : [docs/COVERAGE.md](docs/COVERAGE.md) (couche ATT&CK Navigator incluse) ; mesures : [docs/BENCHMARKS.md](docs/BENCHMARKS.md)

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

Des playbooks proposent des actions de réponse (bloquer une IP, verrouiller un compte, isoler un hôte) exécutées par un agent du lab, en TLS mutuel. Trois modes, du plus prudent au plus permissif : `dry-run` (défaut), `approval`, `auto` ; l'isolement exige deux approbateurs distincts ; chaque décision est signée par un compte nominatif dans `siem-api` et inscrite au journal d'audit en base. Tout se défait (retour arrière).

Modes, actions, validation, playbooks et journal d'audit : [docs/SOAR.md](docs/SOAR.md).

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

## IA : UEBA et assistant SOC (optionnels)

`docker compose --profile ai up -d` démarre `siem-ai`. Chaque heure, il apprend la référence d'authentification de chaque compte (7 jours, PyOD ECOD) et signale les heures qui s'en écartent. Il ne crée pas d'alerte lui-même : il publie un événement, que la règle Sigma `ueba_behavior_anomaly` transforme en alerte `low` avec son explication (dimensions en cause, valeurs habituelles). Son compte OpenSearch est en lecture seule et son réseau n'a pas de sortie Internet.

Le même profil démarre l'**assistant SOC**. Installer d'abord le modèle (la seule étape qui a besoin d'Internet) avec `./scripts/pull_model.ps1`. Sur une alerte ou un incident de http://localhost:9104, le bouton « Résumé par l'IA » (rôle `analyst`) produit en environ 1 min 30, sur CPU, un résumé dont chaque fait cite ses sources. Le contexte est construit par `siem-api` en lecture seule, la réponse est vérifiée puis tracée, et **rien n'est jamais fait** à partir d'elle.

Dans l'interface de triage, l'ordre **« priorité »** classe les alertes ouvertes selon le risque et la précision passée de chaque règle, et la **recherche en langage naturel** traduit une question en plan de recherche affiché puis vérifié, avant toute recherche. Un fournisseur de modèle **distant** est possible mais désactivé par défaut (surcharge `docker-compose.ai-remote.yml`, données pseudonymisées).

Détails et évaluation : [docs/AI_ENGINE.md](docs/AI_ENGINE.md). Vérification : `./scripts/check_ai.ps1` (UEBA) et `./scripts/check_search.ps1` (priorité et recherche), `./scripts/check_assistant.ps1` (assistant, avec une injection de prompt réelle).

## Sauvegardes et alertes d'exploitation

- **Sauvegardes** : un snapshot des index `siem-*` chaque nuit (03:00 UTC) dans le volume `snapshots`, et un `pg_dump` quotidien de PostgreSQL (service `pg-backup`, volume `pg-backups`), 14 jours conservés. À la demande : `./scripts/backup.ps1` (les deux) ; restauration **sans rien écraser** : `./scripts/restore.ps1 -Snapshot <nom>` et `./scripts/restore_postgres.ps1 -Dump <fichier>`. Vérification complète : `./scripts/check_backup.ps1`.
- **Alertes d'exploitation** : 15 règles Prometheus (service injoignable, moteur arrêté, stream presque plein, latence, échecs d'écriture ou de notification, capteur muet…), envoyées par `siem-notify` sur les canaux habituels, au déclenchement puis à la résolution. Liste en cours : http://localhost:9090/alerts.
- **Tableaux de bord** (optionnel) : `docker compose --profile observability up -d grafana`, puis http://localhost:3000 (compte `admin`, mot de passe `GRAFANA_ADMIN_PASSWORD` de `.env`) : vue d'exploitation provisionnée depuis le dépôt.
- **Kubernetes** (démonstration) : manifestes durcis de la couche applicative dans [deploy/kubernetes/](deploy/kubernetes/README.md) ; Compose reste la cible.

Détails, copie hors du poste et liste des alertes : [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Tests et durcissement

Tests Rust (règles, corrélation, Sigma, SOAR, API sur PostgreSQL), tests Vector, tests promtool, et scripts de bout en bout sur le lab (`scripts/check_*.ps1`) ; TLS mutuel interne avec une CA du lab, comptes de service au moindre privilège, conteneurs non root sans capacité. Détails et commandes : [docs/TESTING.md](docs/TESTING.md) ; politique de sécurité : [SECURITY.md](SECURITY.md).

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
