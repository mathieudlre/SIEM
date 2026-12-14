# ADR-0010 — CI GitHub Actions et contrôle de la chaîne d'approvisionnement

- **Statut :** Accepté le 2026-12-14 (validation du plan de phase 2)
- **Date :** 2026-12-14

## Contexte
Constat SEC-09 : aucune CI ; tous les contrôles sont locaux.

## Décision
Workflow `ci.yml` sur chaque push et pull request :
1. `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace` (toolchain épinglée par `rust-toolchain.toml`) ;
2. `vector test` et `vector validate` (image Vector épinglée) ;
3. `cargo deny check` : avis de sécurité (RustSec), licences autorisées, sources ;
4. **gitleaks** : secrets ;
5. construction des images et **Trivy** (vulnérabilités HIGH/CRITICAL bloquantes, avec liste d'exceptions justifiées) ;
6. plus tard : `promtool test rules`, tests d'intégration PostgreSQL, contrat OpenAPI, évaluation IA.

Règles : actions tierces **épinglées par SHA**, `permissions: contents: read` par défaut, Dependabot (cargo, docker, github-actions), images de base épinglées par digest.

## Alternatives
GitLab CI, Woodpecker : équivalents ; le dépôt est sur GitHub.

## Validation
CI verte sur `main` ; une PR qui retire un cas de test d'une règle échoue ; une dépendance avec un avis connu échoue.
