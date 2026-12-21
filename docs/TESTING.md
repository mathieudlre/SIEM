| Vue En direct (lot 15) | Tests unitaires (`live::tests` : bornes, requêtes, mise en forme, réponses partielles) ; `check_api.ps1` (bornes, champs, 400, 401) ; contrôle visuel avec une attaque réelle | `cargo test -p siem-api` ; `./scripts/check_api.ps1` | Job `rust` (tests unitaires) ; reste **manuel** ou sur le lab |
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
| Images | `engine/Dockerfile`, `config/init/Dockerfile`, `ai/Dockerfile` | Voir ci-dessous | Job `images` (matrice) |
| Sauvegardes | `scripts/check_backup.ps1` : snapshot OpenSearch et `pg_dump`, restaurés à côté des données en service puis comparés ; aucune sauvegarde vide ; un `pg_dump` en échec est signalé sans fichier | Stack démarrée | **En partie** : l’échec de `pg_dump` est testé dans le job `compose` |
| Ingestion (lot 5) | `scripts/check_ingestion.ps1` : brut et empreinte, déduplication, DLQ | Stack démarrée | **Non** (exige la stack) |
| Détections statistiques (lot 10) | `tests/statistical/<scénario>/` : un scénario positif et un négatif par règle statistique | `cargo test -p siem-correlate --test statistical` | Oui (job Rust) |
| Mesures (lot 9) | `siemctl bench evaluate` (hors ligne, reproductible) ; `scripts/run_bench.ps1` (charge réelle par paliers, rapport dans `benchmarks/results/`) | Stack démarrée pour la charge | Évaluation : oui (test `evaluation_is_reproducible…`) ; charge : non |
| Moteur (lot 8) | `scripts/check_engine.ps1` : redémarrage au milieu d'un bruteforce réel, alerte RBA, rechargement à chaud | Stack démarrée | **Non** (exige la stack) |
| Incidents (lot 7) | `scripts/check_incidents.ps1` : bruteforce réel regroupé en un incident, cycle de vie, preuve hachée, rapport, MTTA/MTTR, ajout seul, audit | Stack démarrée | **Non** (exige la stack) |
| Plan de contrôle (lots 6a, 6b) | `scripts/check_api.ps1` : rôles, concurrence, verdict recopié, journal en base, recherche bornée ; décisions SOAR par siem-api : `check_phase6.ps1` | Stack démarrée | **Non** (exige la stack) |
| siem-api sur PostgreSQL | `engine/crates/siem-api` (tests marqués « base ») | `$env:SIEM_TEST_DATABASE_URL = 'postgres://…/postgres'` puis `cargo test -p siem-api` | Job `api-db` (PostgreSQL de service) |
| UEBA Python (lot 11) | `ai/tests/` (pytest : agrégats, rareté de l'heure, anomalie injectée détectée et expliquée, sauvegarde et rétention des modèles, évaluation reproductible, signal valide) | `docker build --target test ai/` | Job `ai` (pytest et `pip-audit`) |
| Évaluation UEBA (lot 11) | Jeu synthétique, graine fixe | `docker exec siem-ai python -m siem_ai evaluate --seed 42` | Par le test pytest « évaluation reproductible » |
| Assistant SOC (lot 12a) | `ai/tests/test_assist.py` (pytest : séparation instructions/données, échappement, citations, ancrage, rejets, juge de l’évaluation) ; `siem-api` : quota, `ai_analysis` en ajout seul, contrat OpenAPI | `docker build --target test ai/` ; `cargo test -p siem-api` | Jobs `ai`, `rust`, `api-db` |
| Assistant face à l’injection (lot 12a) | `python -m siem_ai assist-eval` : 20 scénarios contre le modèle réel | `docker exec siem-ai python -m siem_ai assist-eval` | **Non** (exige le modèle ; environ 30 min sur CPU) |
| Assistant de bout en bout (lot 12a) | `scripts/check_assistant.ps1` : injection réelle dans un User-Agent, résumé, aucun effet, traçabilité, isolement | Stack avec `--profile ai` et modèle installé | **Non** |
| Priorisation et recherche assistée (lot 12b) | `ai/tests/test_search_plan.py` (plan : liste autorisée, ancrage dans la question, vocabulaire fermé, mots génériques, pseudonymisation) et `ai/tests/test_remote.py` (fournisseur distant simulé, aucune valeur identifiante envoyée) ; `siem-api` : précision lissée, ordre par les verdicts (PostgreSQL), plan revalidé et borné, recherche tracée | `docker build --target test ai/` ; `cargo test -p siem-api` | Jobs `ai`, `rust`, `api-db` |
| Priorisation et recherche de bout en bout (lot 12b) | `scripts/check_search.ps1` : file de priorité expliquée, question sur une adresse réelle, question hostile, aucune valeur inventée, traçabilité | Stack avec `--profile ai` et modèle installé | **Non** |
| Actifs et rapport SOC (lot 13b) | `scripts/check_assets.ps1` : inventaire chargé, `GET /api/assets`, priorité pondérée et expliquée, rapport JSON et Markdown, paramètres invalides refusés, génération journalisée | Stack démarrée | **Non** |
| Interface (lot 14) | Contrôle visuel dans un navigateur : connexion, cinq vues, détail, thèmes clair et sombre, écran étroit, console sans erreur de CSP ; le test `pages_have_a_strict_csp_and_no_inline_script` garde la CSP, l'absence de script en ligne et de `innerHTML` | `cargo test -p siem-api` ; interface sur http://localhost:9104 | Job `rust` (test CSP) ; contrôle visuel **manuel** |
| Observabilité (lot 13a) | `scripts/check_observability.ps1` : Grafana sain et local, accès anonyme refusé, source Prometheus joignable, tableau de bord provisionné, chaque requête acceptée | Stack avec `--profile observability` | **Non** |
| Kubernetes (lot 13a) | Règles synchronisées (`sync-rules.sh`), rendu Kustomize, schémas (kubeconform, Kubernetes 1.38) ; admission Pod Security vérifiée à la main sur k3s ([deploy/kubernetes/](../deploy/kubernetes/README.md)) | `bash deploy/kubernetes/sync-rules.sh` puis `kubectl kustomize --load-restrictor LoadRestrictionsNone deploy/kubernetes` | Job `kubernetes` |
| SBOM (lot 13a) | CycloneDX par image (Trivy) et des dépendances Rust et Python | — | Jobs `images`, `dependencies` (artefacts `sbom-*`) |
| UEBA de bout en bout (lot 11) | `scripts/check_ai.ps1` : anomalie synthétique → alerte `low` expliquée ; moindre privilège OpenSearch, NATS et réseau vérifié depuis le conteneur | Stack démarrée avec `--profile ai` | **Non** (exige la stack) |
| Bout en bout | `scripts/check_phase0.ps1` à `check_phase7.ps1` | Stack démarrée | **Non** (exige la stack complète, voir limites) |
| Simulation d'attaques | `scripts/simulate_attacks.sh` | `bash scripts/simulate_attacks.sh` | **Non** |

État au lot 15 : **46 tests Python** (`siem-ai`) et **205 tests Rust** (le test des règles vérifie 72 cas de détection, dont 3 pour la règle UEBA), dont 13 qui exigent PostgreSQL (sautés sans `SIEM_TEST_DATABASE_URL`, exécutés par le job CI « api-db ») (dont un test HTTPS de bout en bout de `lab-agent`, une poignée de main mTLS en mémoire, les décisions SOAR relayées par siem-api et journalisées avant l'appel, l'écoute interne qui impose l'acteur du SOAR, la détection de falsification du journal d'audit et chaque raison de rejet d'un événement), 69 cas de détection (18 règles), 8 scénarios statistiques (4 règles), 7 scénarios de corrélation, 43 tests Vector en 6 fichiers, 15 alertes d'exploitation testées par promtool.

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

## Annexe — Tests et durcissement (déplacée du README au lot 9)

### Tests et durcissement

#### Les tests

Les contrôles automatiques (tests, lint, Vector, audit des dépendances, secrets, scan des images) tournent aussi en **intégration continue** à chaque push : voir [docs/TESTING.md](TESTING.md). Politique de sécurité : [SECURITY.md](../SECURITY.md) ; contribution : [CONTRIBUTING.md](CONTRIBUTING.md).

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

#### Simuler des attaques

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

#### TLS : une autorité de certification pour le lab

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

**TLS mutuel interne (lot 3, [ADR-0007](adr/0007-mtls-interne.md))** :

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

#### Comptes OpenSearch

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

#### Conteneurs durcis

| Services | Mesures |
|---|---|
| `siem-engine`, `siem-notify`, `siem-soar` | Utilisateur **non root** (UID 10001, fichiers système en lecture seule pour lui), **aucune capacité Linux** (`cap_drop: ALL`), pas d'élévation de privilèges (`no-new-privileges`) |
| `prometheus`, `mailpit` | Aucune capacité, pas d'élévation |
| `opensearch`, `opensearch-dashboards`, `nats`, `vector` | Pas d'élévation |
| Tous | Ports liés à `127.0.0.1`, mémoire plafonnée, journaux Docker limités à 30 Mo |

**Vérification de bout en bout** : `./scripts/check_phase7.ps1`. Le script lance les tests, vérifie la chaîne de certificats, refuse les identifiants de démo, teste les droits de chaque compte et l'écriture dans les conteneurs. Il cherche aussi chaque secret de `.env` dans les fichiers versionnés, puis relance deux attaques.

