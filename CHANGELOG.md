# Journal des modifications

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Les versions suivent la roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)) : un lot = une entrée.
Les phases 0 à 7 ont été reconstituées à partir de l'historique Git.

## [Non publié]

### Lot 2 — Sauvegardes et alertes d'exploitation
#### Ajouté
- **Sauvegardes OpenSearch** : volume `snapshots` (préparé par le nouveau service one-shot `storage-init`), `path.repo`, dépôt `siem-backups` et politique Snapshot Management `siem-daily` créés par `siem-init` (index `siem-*`, chaque nuit, 14 jours ; réglables par `SNAPSHOT_CRON`, `SNAPSHOT_MAX_AGE`, `SNAPSHOT_MAX_COUNT`).
- Scripts `backup.ps1` (snapshot, liste), `restore.ps1` (restauration sous un préfixe par défaut, `-Replace` explicite pour écraser), `check_backup.ps1` (vérification de bout en bout sans toucher aux index en service) ; module commun `scripts/lib/OpenSearch.ps1`.
- **12 alertes d'exploitation** Prometheus (`config/prometheus/rules/siem.rules.yml`) et leurs tests `promtool` (`siem.test.yml`), exécutés dans un nouveau job de CI.
- **siem-notify** lit les alertes de Prometheus toutes les 30 s et les notifie au déclenchement puis à la résolution (journal, Discord, email selon la sévérité), sans Alertmanager.
- **siem-engine** expose l'occupation du stream `EVENTS` et le retard du consommateur (`siem_events_stream_*`, `siem_consumer_pending`, `siem_consumer_ack_pending`), aussi dans les documents de santé.
- `docs/DEPLOYMENT.md` : installation, mise à jour, sauvegarde et restauration, copie hors du poste, alertes d'exploitation.

#### Modifié
- `siem-notify` : envoi Discord/email factorisé entre alertes de sécurité et alertes d'exploitation.

### Lot 1 — Durcissement rapide
#### Sécurité
- **NATS, moindre privilège** : nouveau compte `admin`, seul autorisé à administrer JetStream, utilisé uniquement par `siem-init`. Vector ne peut plus que publier sur `events.>` ; le moteur ne garde que son consommateur du stream `EVENTS` et la publication des alertes ; notificateur et SOAR ne peuvent plus supprimer de consommateur. Vérifié par `check_phase7.ps1` (tests non destructifs).
- **Mot de passe NATS de l'init** passé par l'environnement de la CLI, plus en argument (visible dans la liste des processus). Nouvelle clé `NATS_ADMIN_PASSWORD` : lancer `./scripts/init_env.ps1` après la mise à jour.
- **Comparaison des jetons** (`siem-soar`, `lab-agent`) : nouvelle crate `siem-auth`, empreintes SHA-256 comparées en temps constant ; la longueur du secret ne fuit plus. Décodeur Base64 maison remplacé par la crate `base64`.
- **Entrée de rejeu Vector** : 2 000 événements/s au plus, 256 Kio par événement ; un événement trop gros est remplacé par un témoin `oversized` indexé (protège le sink NATS, `max_payload` 1 Mo).
- **Images épinglées par digest** (Compose, Dockerfiles, outils de la CI) : une image republiée sous le même tag n'est plus prise sans revue.

#### Corrigé
- README : retrait des profils Compose `zeek` et `misp`, qui n'existaient pas.

#### Ajouté
- `docs/TECHNICAL_DEBT.md` (suivi de la dette DEBT-01 à DEBT-08).
- Tests : `siem-auth` (3), Bearer exact dans l'API SOAR, 2 tests Vector du rejeu (taille), contrôle NATS dans `check_phase7.ps1`.

### Lot 0 — CI et chaîne d'approvisionnement
#### Ajouté
- Intégration continue GitHub Actions (`.github/workflows/ci.yml`) : rustfmt, clippy, tests Rust, `vector test` et `vector validate`, syntaxe Docker Compose, recherche de secrets dans tout l'historique (gitleaks), audit des dépendances Rust (cargo-deny : avis RustSec, licences, provenance), construction et scan Trivy des images du SIEM. Exécution aussi chaque lundi.
- `engine/deny.toml` : licences autorisées, interdiction des sources Git inconnues, deux exceptions RustSec justifiées et datées.
- Dependabot (`.github/dependabot.yml`) : crates, actions, images Docker, Compose.
- `.gitleaksignore` : deux faux positifs vérifiés.
- Documentation : `SECURITY.md`, `CONTRIBUTING.md`, ce `CHANGELOG.md`, `docs/TESTING.md`, `docs/LICENCES.md` ; audit, analyse des références, matrice, architecture cible, roadmap, modèle de menace, protocole de benchmark et 12 ADR dans `docs/`.

#### Corrigé (sécurité)
- Images `siem-engine`, `siem-notify`, `siem-soar` : correctifs Debian appliqués à la construction (`apt-get upgrade`), qui ferment des vulnérabilités HIGH de glibc et zstd présentes dans `debian:13.8-slim`.
- Image d'initialisation : CLI `nats` 0.5.2 téléchargée depuis la release officielle et vérifiée par SHA-256, à la place de la 0.5.1 de `nats-box` (dépendance `golang.org/x/net` vulnérable) ; paquets Alpine mis à jour à la construction.

## Phase 7 — Tests et durcissement (2026-12-14)
- Matrice de tests Sigma par fonctionnalité ; couverture imposée (cas positif et négatif par règle, scénarios par corrélation).
- `scripts/simulate_attacks.sh` (scénarios façon Atomic Red Team, cibles du lab uniquement).
- CA du lab (`certs-init`), TLS vérifié vers OpenSearch, fin des certificats et comptes de démo.
- Comptes OpenSearch par service, à moindre privilège ; conteneurs maison non root, sans capacités.

## Phase 6 — SOAR (2026-12-14)
- `siem-soar` : playbooks YAML, modes `dry-run` / `approval` / `auto` plafonnés par `SOAR_MAX_MODE`, journal `siem-soar-actions`, expiration, retour arrière, page et API de validation.
- `lab-agent` : blocage d'IP, désactivation de compte, quarantaine réseau ; sans shell, cibles protégées.
- `siemctl soar list / show / approve / reject / rollback`.

## Phase 5 — Notifications et dashboards (2026-12-14)
- `siem-notify` : routage par niveau, déduplication, regroupement ; Discord et email (Mailpit).
- Quatre dashboards versionnés, santé de la pipeline.

## Phase 4 — Corrélation, ATT&CK, threat intel (2026-12-14)
- `siem-correlate` : event_count, value_count, temporal, temporal_ordered.
- `siem-attack` : ATT&CK v20.1, techniques révoquées traduites, score de risque expliqué.
- `siem-intel` : IOC locaux, AbuseIPDB, OTX, MISP ; cache, quotas, aucune IP privée envoyée.

## Phase 3 — Nouvelles sources (2026-12-14)
- Windows (rejeu OTRF), CloudTrail, M365, nginx, nftables, Suricata ; 7 règles.

## Phase 2 — Moteur de détection Rust (2026-12-14)
- NATS → Sigma (rsigma) → alertes OpenSearch et NATS, livraison au moins une fois, métriques Prometheus.

## Phase 1 — Collecte Linux (2026-12-14)
- syslog, auth, auditd rejoué → Vector → ECS → OpenSearch et NATS.

## Phase 0 — Socle (2026-12-14)
- OpenSearch, OpenSearch Dashboards, NATS JetStream, arborescence, fins de ligne LF.
