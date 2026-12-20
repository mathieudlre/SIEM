# Tests

## Niveaux de test

| Niveau | Où | Lancement local | En CI |
|---|---|---|---|
| Format et lint Rust | `engine/` | `cargo fmt --all -- --check` ; `cargo clippy --all-targets -- -D warnings` | Job `rust` |
| Tests unitaires Rust | Modules `#[cfg(test)]` de chaque crate | `cargo test --workspace` | Job `rust` |
| Règles de détection | `tests/detection/<règle>/match_*.json`, `nomatch_*.json` | `cargo test -p siem-sigma` | Job `rust` |
| Fonctionnalités Sigma | `engine/crates/siem-sigma/tests/sigma_features.rs` | `cargo test -p siem-sigma` | Job `rust` |
| Corrélations | `tests/correlation/<scénario>/` | `cargo test -p siem-correlate` | Job `rust` |
| Tags ATT&CK du dépôt | `engine/crates/siem-attack/tests/repo_rules.rs` | `cargo test -p siem-attack` | Job `rust` |
| Normalisation | `collectors/vector/tests/` | `./scripts/test_vector.ps1` | Job `vector` (`test` + `validate`) |
| Dépendances Rust | `engine/deny.toml` | `cargo deny check` (depuis `engine/`) | Job `dependencies` |
| Compose | `docker-compose.yml` | `docker compose --env-file .env.example config --quiet` | Job `compose` |
| Alertes d'exploitation | `config/prometheus/rules/siem.rules.yml`, `siem.test.yml` | Voir [DEPLOYMENT.md §4](DEPLOYMENT.md#4-alertes-dexploitation) | Job `prometheus` (`check config` + `test rules`) |
| Secrets | Historique Git complet | Voir ci-dessous | Job `secrets` |
| Images | `engine/Dockerfile`, `config/init/Dockerfile` | Voir ci-dessous | Job `images` (matrice) |
| Sauvegardes | `scripts/check_backup.ps1` : snapshot OpenSearch et `pg_dump`, restaurés à côté des données en service puis comparés | Stack démarrée | **Non** (exige la stack) |
| Ingestion (lot 5) | `scripts/check_ingestion.ps1` : brut et empreinte, déduplication, DLQ | Stack démarrée | **Non** (exige la stack) |
| Moteur (lot 8) | `scripts/check_engine.ps1` : redémarrage au milieu d'un bruteforce réel, alerte RBA, rechargement à chaud | Stack démarrée | **Non** (exige la stack) |
| Incidents (lot 7) | `scripts/check_incidents.ps1` : bruteforce réel regroupé en un incident, cycle de vie, preuve hachée, rapport, MTTA/MTTR, ajout seul, audit | Stack démarrée | **Non** (exige la stack) |
| Plan de contrôle (lots 6a, 6b) | `scripts/check_api.ps1` : rôles, concurrence, verdict recopié, journal en base, recherche bornée ; décisions SOAR par siem-api : `check_phase6.ps1` | Stack démarrée | **Non** (exige la stack) |
| siem-api sur PostgreSQL | `engine/crates/siem-api` (tests marqués « base ») | `$env:SIEM_TEST_DATABASE_URL = 'postgres://…/postgres'` puis `cargo test -p siem-api` | Job `api-db` (PostgreSQL de service) |
| Bout en bout | `scripts/check_phase0.ps1` à `check_phase7.ps1` | Stack démarrée | **Non** (exige la stack complète, voir limites) |
| Simulation d'attaques | `scripts/simulate_attacks.sh` | `bash scripts/simulate_attacks.sh` | **Non** |

État au lot 8 : **172 tests Rust**, dont 11 qui exigent PostgreSQL (sautés sans `SIEM_TEST_DATABASE_URL`, exécutés par le job CI « api-db ») (dont un test HTTPS de bout en bout de `lab-agent`, une poignée de main mTLS en mémoire, les décisions SOAR relayées par siem-api et journalisées avant l'appel, l'écoute interne qui impose l'acteur du SOAR, la détection de falsification du journal d'audit et chaque raison de rejet d'un événement), 65 cas de détection (17 règles), 7 scénarios de corrélation, 43 tests Vector en 6 fichiers, 15 alertes d'exploitation testées par promtool.

## Commandes locales équivalentes à la CI

Secrets dans l'historique (gitleaks, en mode `git` : seuls les fichiers versionnés comptent) :

```powershell
docker run --rm -v "${PWD}:/repo" ghcr.io/gitleaks/gitleaks:v8.30.1 git /repo --redact --no-banner --gitleaks-ignore-path /repo/.gitleaksignore
```

Construction et scan d'une image (ici le moteur) :

```powershell
docker build -t siem-ci/siem-engine:local --build-arg BIN=siem-engine engine
```

```powershell
docker run --rm -v //var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.77.0 image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 siem-ci/siem-engine:local
```

Le mode `dir` de gitleaks n'est **pas** pertinent ici : il lit aussi `.env` et `engine/target/`, qui ne sont pas versionnés.

## Politique des exceptions

| Outil | Fichier | Règle |
|---|---|---|
| cargo-deny | `engine/deny.toml` (`[advisories] ignore`) | Identifiant RustSec + raison + date de réexamen |
| gitleaks | `.gitleaksignore` | Empreinte + commentaire expliquant le faux positif |
| Trivy | (aucune à ce jour) | Un fichier `.trivyignore` avec CVE + raison + date si besoin |

Une exception sans justification est refusée en revue.

## Limites connues

- Les tests de bout en bout exigent la stack complète (≈ 6 Go de RAM) et des scripts PowerShell : ils ne tournent pas en CI. Leur regroupement en une suite d'intégration exécutable sous Linux est suivi dans la roadmap (DEBT-04).
- `siem-engine` (boucle de consommation, ACK/NAK) n'a qu'un test unitaire ; un test d'intégration NATS + OpenSearch est prévu au lot 5.
- Pas encore de test de charge ni de mesure de précision et de rappel : voir [BENCHMARKS.md](BENCHMARKS.md) (lot 9).
- Seules les images du SIEM sont scannées. Les images tierces (OpenSearch, NATS, Vector…) et celles du lab ne le sont pas.
