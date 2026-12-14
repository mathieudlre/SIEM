# Journal des modifications

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Les versions suivent la roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)) : un lot = une entrée.
Les phases 0 à 7 ont été reconstituées à partir de l'historique Git.

## [Non publié]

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
