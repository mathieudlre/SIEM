# SIEM hybride de lab

Un SIEM de homelab pour apprendre. La collecte, le stockage et la visualisation reposent sur des briques open source éprouvées (Vector, NATS JetStream, OpenSearch). La détection, la corrélation et la réponse sont assurées par un **moteur maison écrit en Rust**.

> ⚠️ **Lab uniquement.** Aucune action de réponse ne doit toucher une machine hors du lab. Le mode `dry-run` est actif par défaut (`SOAR_MAX_MODE=dry-run`).

## État d'avancement

| Phase | Contenu | État |
|---|---|---|
| 0 | Arborescence, compose minimal (OpenSearch, Dashboards, NATS), docs | ✅ |
| 1 | Collecte Linux → Vector → ECS → OpenSearch | ⏳ |
| 2 | Moteur Rust minimal + 3 règles Sigma | ⏳ |
| 3 | Sources Windows (rejeu), réseau, cloud, web | ⏳ |
| 4 | Corrélation, ATT&CK, threat intel | ⏳ |
| 5 | Alerting Discord + dashboards | ⏳ |
| 6 | SOAR : playbooks, modes, rollback | ⏳ |
| 7 | Tests et durcissement | ⏳ |

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    L[Victime Linux<br/>sshd + rsyslog + auditd]
    W[Rejeu OTRF<br/>Sysmon / Security]
    WV[VM Windows optionnelle<br/>Winlogbeat]
    N[Suricata<br/>+ Zeek option]
    FW[lab-agent firewall<br/>logs nftables]
    WEB[Nginx victime]
    C[Rejeu CloudTrail / M365]
  end
  L & W & WV & N & FW & WEB & C --> V[Vector<br/>parsing + normalisation ECS]
  V -->|events.*| NATS[(NATS JetStream)]
  V -->|_bulk| OS[(OpenSearch)]
  NATS --> E[Moteur Rust<br/>Sigma · corrélation · ATT&CK · TI · dédup]
  E -->|alertes| OS
  E -->|webhook| D[Discord / email]
  E -->|playbooks| S[SOAR]
  S -->|HTTP| FW
  S -->|HTTP| AD[lab-agent<br/>annuaire simulé]
  S -->|proxy socket restreint| DK[Isolation conteneurs<br/>label siem.lab=true]
  E -->|/metrics| P[Prometheus]
  OS --> OSD[OpenSearch Dashboards]
  TI[AbuseIPDB · OTX · MISP option · IOC locaux] -.-> E
```

**Principes de conception :**

- **Vector écrit à la fois dans OpenSearch et dans NATS.** Si le moteur Rust est arrêté (recompilation, crash), la recherche brute continue de fonctionner, et JetStream garde les événements jusqu'à ce que le moteur les reprenne.
- **Un seul schéma, ECS** (Elastic Common Schema). Toutes les sources y sont converties dans Vector, avant le bus. Le moteur ne voit donc qu'un seul format.
- **Le moteur n'a aucun privilège système.** Les actions de réponse passent par des services du lab (API HTTP) ou par un proxy Docker restreint.

## Budget mémoire

L'hôte a 31 Go ; la VM WSL2 de Docker Desktop en voit 16 Go.

| Service | `mem_limit` | Phase | Remarque |
|---|---|---|---|
| opensearch | 3 Go (heap 1,5 Go) | 0 | La heap vaut environ 50 % de la limite : le reste sert au cache disque de Lucene |
| opensearch-dashboards | 1 Go | 0 | Node.js |
| nats | 256 Mo | 0 | JetStream sur disque, plafonné à 2 Go |
| vector | 256 Mo | 1 | |
| siem-engine (Rust) | 256 Mo | 2 | |
| prometheus | 256 Mo | 2 | Rétention 7 jours |
| suricata | 512 Mo | 3 | |
| victimes, attaquant, lab-agent | ~350 Mo | 1–6 | |
| **Total socle (fin de projet)** | **≈ 6 Go** | | |
| zeek (profil `zeek`) | 512 Mo | option | |
| MISP (profil `misp`) | ≈ 3 Go | option | |

## Installation

Prérequis : Docker Desktop (backend WSL2), avec au moins 8 Go alloués à sa VM.

```powershell
Copy-Item .env.example .env
```

Ensuite, édite `.env` et remplace chaque `CHANGE_ME` par une valeur forte. Le mot de passe d'OpenSearch doit comporter une majuscule, une minuscule, un chiffre et un caractère spécial. Évite le caractère `$`, que Docker Compose interprète.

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
| API OpenSearch | https://localhost:9200 (certificat auto-signé) | idem |
| Monitoring NATS | http://localhost:8222 | — |

Vérification rapide de l'état du cluster :

```powershell
./scripts/check_phase0.ps1
```

## Arborescence

```
collectors/   configs Vector (VRL par source), Suricata, Zeek
config/       configs des services du socle (NATS…)
engine/       workspace Cargo du moteur Rust
rules/        sigma/, correlation/, mappings/ (champs Sigma → ECS)
playbooks/    playbooks SOAR en YAML
dashboards/   saved objects NDJSON, politiques ISM, index templates
datasets/     scripts de téléchargement des jeux publics (données non versionnées)
lab/          conteneurs du lab : victimes, attaquant, lab-agent
scripts/      simulate_attacks.sh, chargement des dashboards, vérifications
tests/        cas de détection (doit / ne doit pas déclencher)
docs/         notes de conception
```

## Ajouter une source, une règle ou un playbook

Ces procédures seront rédigées aux phases 1 (source), 2 (règle) et 6 (playbook).

## Dépannage

| Symptôme | Cause probable | Solution |
|---|---|---|
| `failed to connect to the docker API … dockerDesktopLinuxEngine` | Docker Desktop n'est pas lancé | Lancer Docker Desktop et attendre que son icône soit verte |
| OpenSearch redémarre en boucle, avec `max virtual memory areas vm.max_map_count [65530] is too low` dans les logs | Réglage du noyau de la VM WSL2 | `wsl -d docker-desktop sysctl -w vm.max_map_count=262144` (Docker Desktop récent le règle déjà) |
| OpenSearch s'arrête avec le code 137 | Mémoire insuffisante (OOM) | Baisser `OPENSEARCH_HEAP` ou augmenter la RAM de WSL dans `%USERPROFILE%\.wslconfig` |
| `password … is weak` au premier démarrage | Mot de passe admin trop simple | Le renforcer dans `.env`, puis lancer `docker compose down -v` (cela **efface les données**) et `up -d` |
| `required variable … is missing` | Le fichier `.env` est absent ou incomplet | `Copy-Item .env.example .env`, puis remplir les valeurs |

## Licences tierces

Les règles issues de [SigmaHQ](https://github.com/SigmaHQ/sigma) sont sous licence [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). L'attribution est conservée dans chaque règle.
