# Déploiement et exploitation

> Lab mono-poste : Docker Desktop (WSL2) sous Windows, ou Docker sur Linux. Architecture : [ARCHITECTURE.md](ARCHITECTURE.md) ; choix de Compose : [ADR-0011](adr/0011-deploiement-compose.md).

## 1. Installation

Prérequis : Docker Desktop avec au moins 8 Go alloués à sa VM (budget de la stack : ≈ 6 Go, voir le README).

```powershell
./scripts/init_env.ps1
```

```powershell
docker compose up -d
```

`init_env.ps1` crée `.env` depuis `.env.example` et remplace chaque `CHANGE_ME` par un secret aléatoire, sans jamais afficher ni modifier une valeur existante. Ordre de démarrage (géré par Compose) :

```mermaid
flowchart LR
  C[certs-init<br/>CA et certificats] --> S[storage-init<br/>volume de snapshots]
  S --> OS[OpenSearch]
  C --> OS
  OS --> I[siem-init<br/>comptes, templates, ISM,<br/>snapshots, streams NATS]
  N[NATS] --> I
  I --> V[Vector] & E[siem-engine] & NT[siem-notify] & SO[siem-soar] & D[Dashboards]
```

Vérification : `./scripts/check_phase0.ps1` (socle), puis les autres `check_phase*.ps1` selon le besoin.

## 2. Mise à jour

Après un `git pull` :

```powershell
./scripts/init_env.ps1
```

```powershell
docker compose build
```

```powershell
docker compose up -d
```

`init_env.ps1` ajoute les nouvelles clés de `.env.example` (par exemple `NATS_ADMIN_PASSWORD` au lot 1) sans toucher aux autres. `siem-init` est idempotent : il est relancé au démarrage et met à jour comptes, templates, politiques et streams.

**Passage au lot 3 (TLS interne).** `certs-init` émet les nouveaux certificats au démarrage suivant (la CA existante est conservée). Tous les clients NATS passent en TLS en même temps : NATS refuse désormais toute connexion en clair, donc mettre à jour **toute** la pile d'un coup (`build` puis `up -d` ci-dessus), pas service par service. Exporter ensuite la CA pour `siemctl` :

```powershell
./scripts/export_ca.ps1
```

Un moteur lancé hors Docker (port 4222) doit maintenant présenter un certificat client : définir `NATS_URL=tls://localhost:4222`, `NATS_CA_FILE`, `NATS_CERT_FILE` et `NATS_KEY_FILE` (certificat à copier depuis le volume `certs`, sous-dossier `engine/`).

**Passage au lot 4 (comptes nominatifs).** `init_env.ps1` crée `secrets/siem-users.yml` (vide, hors git). Après `build` et `up -d`, personne ne peut valider d'action tant qu'aucun compte n'existe ; en créer au moins un, depuis `engine/` :

```powershell
cargo run -q -p siemctl -- user add <nom> --role responder
```

L'ancienne clé `SOAR_API_TOKEN` de `.env` n'est plus lue. Pour Dashboards, des comptes analystes nominatifs se créent avec `./scripts/add_os_user.ps1` (voir [SOAR.md](SOAR.md)).

**Passage au lot 13b.** Reconstruire `siem-api` (`docker compose build siem-api-migrate`), puis `docker compose up -d` : `siem-api` lit l'inventaire `config/assets/assets.yml` (monté en lecture seule) ; une erreur de syntaxe l'empêche de démarrer. Adapter l'inventaire à son parc : noms d'hôte tels qu'ils figurent dans les alertes.

**Passage au lot 13a.** `./scripts/init_env.ps1` ajoute `GRAFANA_ADMIN_PASSWORD`. Rien ne change sans le profil `observability` ; avec : `docker compose --profile observability up -d grafana`.

**Passage au lot 12b.** Reconstruire les images de `siem-api` (`docker compose build siem-api-migrate`, qui construit `siem-lab/api:dev`) et de `siem-ai` (`docker compose --profile ai build siem-ai`), puis `docker compose --profile ai up -d`. La migration `20261221000001` (recherche tracée dans `ai_analysis`) est appliquée par `siem-api-migrate`. Le fournisseur distant reste **désactivé** : pour l'activer, renseigner `AI_REMOTE_URL`, `AI_REMOTE_MODEL` et `AI_REMOTE_KEY` dans `.env`, puis ajouter `-f docker-compose.yml -f docker-compose.ai-remote.yml` aux commandes Compose (lire d'abord [AI_ENGINE.md](AI_ENGINE.md) §16).

**Passage au lot 12a (assistant SOC).** `./scripts/init_env.ps1` ajoute les réglages `AI_*` et `OLLAMA_CPUS`. Le script d'initialisation des certificats a changé : reconstruire l'image d'initialisation pour que `certs-init` émette le certificat serveur de `siem-ai`, puis installer le modèle (environ 2,5 Go, la seule étape qui a besoin d'Internet) :

```powershell
docker compose build siem-init
```

```powershell
./scripts/pull_model.ps1
```

```powershell
docker compose --profile ai up -d --build
```

`siem-api-migrate` crée la table `ai_analysis`. Sans le profil `ai`, l'assistant répond « siem-ai injoignable » (tracé comme une erreur) ; pour le désactiver complètement, laisser `AI_URL` vide dans `.env`. Vérification : `./scripts/check_assistant.ps1`.

**Passage au lot 11 (UEBA).** Lancer d'abord `./scripts/init_env.ps1` : il ajoute `OPENSEARCH_AI_PASSWORD` et `NATS_AI_PASSWORD`, exigés **même sans** le profil `ai` (NATS et `siem-init` créent toujours le compte, inutilisé tant que le service ne tourne pas). `up -d` recrée NATS (nouvelle variable), qui relit alors sa configuration. Pour démarrer l'UEBA :

```powershell
docker compose --profile ai up -d --build
```

Sans `--profile ai`, `siem-ai` ne démarre pas et le reste de la pile est inchangé. Vérification : `./scripts/check_ai.ps1`.

**Passage au lot 8 (moteur à état persistant).** `build`, `up -d`, puis `docker compose restart nats` : le compte `engine` reçoit l'accès à son bucket KV `CORRELATION`, créé par `siem-init`. Au premier démarrage, le moteur part à vide (« pas d'état de corrélation sauvegardé ») ; ensuite, il reprend ses fenêtres à chaque redémarrage.

**Passage au lot 6b (décisions SOAR via siem-api).** `build` puis `up -d` suffisent : `certs-init` émet les certificats serveur de `siem-soar` et `siem-api`, `storage-init` prépare le volume `pg-backups`, `siem-init` retire au SOAR ses droits sur `siem-audit`, `siem-api-migrate` ajoute le suivi de recopie. La page http://localhost:9102 n'existe plus : les décisions se prennent sur http://localhost:9104, et `siemctl soar` vise :9104 (variable `SIEM_API_URL` au lieu de `SOAR_URL`).

**Passage au lot 6a (plan de contrôle).** Lancer d'abord `./scripts/init_env.ps1` : il ajoute 5 secrets (PostgreSQL, comptes OpenSearch et NATS de `siem-api`). Après `build` et `up -d`, redémarrer NATS, dont la configuration (nouveau compte `api`) est montée depuis le dépôt :

```powershell
docker compose restart nats
```

Les mots de passe PostgreSQL sont fixés **à la création** de la base (volume `pg-data`) ; les changer ensuite dans `.env` ne suffit pas, il faut aussi `ALTER ROLE` dans PostgreSQL. Au premier démarrage, `siem-api` reprend les alertes des 7 derniers jours depuis NATS.

**Passage au lot 5 (qualité d'ingestion).** Après `build` et `up -d`, redémarrer NATS et Vector, dont les configurations sont montées depuis le dépôt (Compose ne les recharge pas seul) :

```powershell
docker compose restart nats vector
```

`siem-init` crée le stream `DLQ`. Il tente d'ajouter les nouveaux champs aux index d'événements existants ; un avertissement « mapping event.* » est normal si Vector a déjà écrit `event.original` dans l'index du jour : les index suivants prennent le template.

**Renouvellement des certificats.** `certs-init` réémet un certificat à 30 jours de son expiration, mais les services ne relisent leurs certificats qu'au démarrage : après un renouvellement, `docker compose restart`.

**Avant une mise à jour importante**, faire une sauvegarde nommée :

```powershell
./scripts/backup.ps1 -Name avant-maj
```

## 3. Sauvegarde et restauration

### Ce qui est sauvegardé

| Donnée | Sauvegarde | Où |
|---|---|---|
| Base PostgreSQL `siem` (état de triage, journal d'audit en service) | **Automatique**, `pg_dump` quotidien par le service `pg-backup` (au démarrage puis toutes les 24 h, 14 jours conservés) ; à la demande avec `backup.ps1` ou `backup_postgres.ps1` | Volume Docker `pg-backups` |
| Index `siem-*` (événements, alertes, santé, journal SOAR) | **Automatique**, chaque nuit à 03:00 UTC (politique Snapshot Management `siem-daily`) ; à la demande avec `backup.ps1` | Dépôt `siem-backups`, volume Docker `snapshots` |
| État de corrélation, groupes de notifications | Non (en mémoire, voir ADR-0012) | — |
| Stream NATS `EVENTS` | Non : tampon de 24 h, les événements sont aussi dans OpenSearch | Volume `nats-data` |
| Métriques Prometheus | Non (7 jours, reconstructibles) | Volume `prometheus-data` |
| `.env` (secrets), volume `certs` (CA du lab) | **Non : à sauvegarder soi-même**, hors du dépôt Git | Poste |

Réglages (`.env`) : `SNAPSHOT_CRON` (expression cron, UTC), `SNAPSHOT_MAX_AGE` (14d), `SNAPSHOT_MAX_COUNT` (14). Les snapshots sont **incrémentaux** : seuls les segments nouveaux sont copiés. Appliquer un changement : `docker compose run --rm siem-init`.

### Commandes

| Besoin | Commande |
|---|---|
| Snapshot immédiat | `./scripts/backup.ps1` (nom `manuel-<date UTC>`) ou `./scripts/backup.ps1 -Name <nom>` |
| Lister les snapshots | `./scripts/backup.ps1 -List` |
| Consulter un snapshot **sans rien écraser** | `./scripts/restore.ps1 -Snapshot <nom>` → index `restored-siem-*` |
| Restaurer une partie | `./scripts/restore.ps1 -Snapshot <nom> -Indices 'siem-alerts-*'` |
| **Remplacer** des index par leur sauvegarde | `./scripts/restore.ps1 -Snapshot <nom> -Indices '<index>' -Replace` — les index sont fermés puis restaurés ; **les documents écrits après le snapshot sont perdus** |
| Sauvegarde PostgreSQL immédiate | `./scripts/backup_postgres.ps1` (aussi faite par `backup.ps1`) ; liste : `-List` |
| Consulter une sauvegarde PostgreSQL **sans rien écraser** | `./scripts/restore_postgres.ps1 -Dump <fichier>` → base `siem_restored` (`-Database <nom>` pour un autre nom) |
| **Remplacer** la base en service | `./scripts/restore_postgres.ps1 -Dump <fichier> -Replace` — `siem-api` et `siem-soar` sont arrêtés pendant la restauration ; **le triage et le journal écrits après la sauvegarde sont perdus** |
| Vérifier toute la chaîne | `./scripts/check_backup.ps1` (snapshot de test, restauration sous un autre nom, comparaison, nettoyage ; ne touche pas aux index en service ; même principe pour PostgreSQL : restauration dans la base `siem_check_restore`, comparaison, suppression) |

Les index restaurés sous un préfixe ne correspondent plus à `siem-*` : ils n'apparaissent pas dans les dashboards et la rétention ISM ne les supprime pas. Les supprimer après usage (Dashboards → Dev Tools : `DELETE /restored-*`).

Réglages PostgreSQL (`.env`) : `PG_BACKUP_INTERVAL_SECS` (86400), `PG_BACKUP_RETENTION_DAYS` (14).

### Copie hors du poste

Le volume `snapshots` est sur la même machine que les données : il protège d'une erreur (index supprimé, mise à jour ratée), **pas** d'une panne de disque. Pour une copie externe, archiver le volume :

```powershell
docker run --rm -v siem-lab_snapshots:/s:ro -v "${PWD}:/out" alpine tar czf /out/siem-snapshots.tgz -C /s .
```

Même principe pour les sauvegardes PostgreSQL (fichiers `.dump`, restaurables avec `pg_restore` sur n'importe quel PostgreSQL 17) :

```powershell
docker run --rm -v siem-lab_pg-backups:/b:ro -v "${PWD}:/out" alpine tar czf /out/siem-pg-backups.tgz -C /b .
```

Restauration sur une nouvelle installation : extraire l'archive dans le volume `snapshots` (même commande avec `tar xzf`, volume monté en écriture), relancer `siem-init`, puis `restore.ps1`.

## 4. Alertes d'exploitation

Prometheus évalue les règles de `config/prometheus/rules/siem.rules.yml` ; `siem-notify` lit ses alertes toutes les 30 s et les envoie sur les mêmes canaux que les alertes de sécurité, une fois au déclenchement (« EN COURS ») et une fois à la résolution (« RÉSOLU »). Les alertes `warning` vont dans le journal et sur Discord ; les `critical` aussi par email (avec les réglages par défaut `NOTIFY_MIN_LEVEL` et `EMAIL_MIN_LEVEL`). Liste en cours : http://localhost:9090/alerts.

| Alerte | Sévérité | Condition |
|---|---|---|
| `SiemServiceInjoignable` | critical | Une cible Prometheus ne répond plus depuis 2 min |
| `SiemMoteurNeTraiteRien` | critical | Vector publie dans NATS mais le moteur ne traite rien depuis 15 min |
| `SiemStreamEventsPresquePlein` | warning | Stream `EVENTS` rempli à plus de 80 % |
| `SiemStreamEventsPlein` | critical | Plus de 95 % : des événements sont supprimés sans analyse |
| `SiemRetardDeTraitement` | warning | Plus de 10 000 événements en attente pendant 10 min |
| `SiemLatenceDeDetection` | warning | Latence p95 supérieure à 2 min pendant 10 min |
| `SiemEcritureDesAlertesEnEchec` | critical | Échec d'écriture des alertes (OpenSearch ou NATS) |
| `SiemCorrelationSaturee` | warning | Des groupes de corrélation ont été abandonnés |
| `SiemCapteurReseauMuet` | warning | Suricata n'envoie plus rien depuis 30 min (seule source continue du lab) |
| `SiemRejeuEcarte` | warning | Rejeu : débit dépassé ou événement trop volumineux |
| `SiemNotificationsEnEchec` | warning | Échec d'envoi Discord ou email |
| `SiemActionDeReponseEnEchec` | warning | Action SOAR ou retour arrière en échec |

Ajouter une alerte : l'écrire dans `siem.rules.yml`, ajouter un cas positif et un cas négatif dans `siem.test.yml`, vérifier avec :

```powershell
docker run --rm -v "${PWD}/config/prometheus:/p:ro" -w /p/rules --entrypoint promtool prom/prometheus:v3.17.0 test rules siem.test.yml
```

puis `docker compose restart prometheus`.

**Limites :** si Prometheus est arrêté, aucune alerte d'exploitation n'est évaluée (`siem-notify` journalise l'erreur de lecture et ne déclare rien « résolu ») ; un redémarrage de `siem-notify` renotifie les alertes encore en cours ; l'échec d'un snapshot planifié n'est pas encore alerté (DEBT-09).

## 4 bis. Tableaux de bord Grafana (lot 13a, optionnel)

Prometheus suffit pour les alertes ; Grafana ajoute une vue d'exploitation lisible. Profil `observability` :

```powershell
docker compose --profile observability up -d grafana
```

http://localhost:3000, compte `admin`, mot de passe `GRAFANA_ADMIN_PASSWORD` (créé par `init_env.ps1`). Le tableau de bord « SIEM — vue d'exploitation » (`config/grafana/dashboards/siem-overview.json`) est provisionné depuis le dépôt et non modifiable dans l'interface : services surveillés, événements par source, alertes par niveau, latence de détection p95, file JetStream, remplissage du stream, événements invalides, erreurs d'écriture, actions SOAR, règles les plus actives. Grafana ne lit que Prometheus ; pas d'accès anonyme ni d'inscription. Vérification : `./scripts/check_observability.ps1`.

## 4 ter. Kubernetes (lot 13a, démonstration)

Manifestes Kustomize de la couche applicative (`siem-engine`, `siem-api`) dans [deploy/kubernetes/](../deploy/kubernetes/README.md) : Pod Security « restricted », NetworkPolicies en refus par défaut, secrets créés hors du dépôt, règles en ConfigMaps. NATS, OpenSearch et PostgreSQL y sont des services externes. Docker Compose reste la cible de référence (ADR-0011).

## 5. Ports (tous liés à 127.0.0.1)

| Port | Service |
|---|---|
| 5601 | OpenSearch Dashboards |
| 9200 | API OpenSearch (TLS, CA du lab) |
| 4222, 8222 | NATS (clients en TLS mutuel, monitoring HTTP) |
| 8080, 8686 | Vector (rejeu HTTPS authentifié, API) |
| 9090 | Prometheus |
| 9100, 9101 | Métriques du moteur et du notificateur |
| 9104, 9105 | siem-api : interface de triage et de validation des actions SOAR, API ; métriques |
| 8025 | Mailpit (emails du lab) |
| 3000 | Grafana (profil `observability`, compte `admin`, mot de passe `GRAFANA_ADMIN_PASSWORD` de `.env`) |
