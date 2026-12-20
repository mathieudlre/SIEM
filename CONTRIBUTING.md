# Contribuer

## Prérequis

- Docker Desktop (backend WSL2), au moins 8 Go alloués à sa VM.
- Rust : la version est épinglée par `engine/rust-toolchain.toml` (rustup l'installe seul).
- PowerShell pour les scripts de `scripts/`, Git Bash pour `simulate_attacks.sh`.
- Optionnel : `cargo install --locked cargo-deny` pour l'audit des dépendances.

Installation : voir le [README](README.md#installation).

## Règles du projet

1. **Rien sans test.** Une règle Sigma vient avec au moins un `match_*.json` et un `nomatch_*.json` ; une corrélation avec un scénario positif et un négatif ; une source de logs avec un test Vector positif et un négatif ; une fonction Rust avec ses tests unitaires. `cargo test` échoue si une règle n'a pas ses deux cas.
2. **Les logs sont hostiles.** Toute valeur venant d'un événement est validée, bornée et échappée ; jamais passée à un shell, jamais insérée avec `innerHTML`, jamais interprétée comme une instruction (IA comprise).
3. **Moindre privilège.** Un service = un compte, avec les seuls droits dont il a besoin.
4. **Pas de secret dans Git.** Valeurs dans `.env` (ignoré) ; la clé correspondante dans `.env.example` avec `CHANGE_ME`.
5. **Décisions structurantes = ADR.** Nouvelle brique, changement de schéma, d'authentification ou de stockage : un fichier dans `docs/adr/`, validé avant le code.
6. **Simplicité.** Pas de nouvelle technologie sans besoin démontré (ADR-0002).
7. **Langue :** code commenté, documentation et messages en français.

## Avant d'ouvrir une pull request

Depuis `engine/` :

```powershell
cargo fmt --all -- --check
```

```powershell
cargo clippy --all-targets -- -D warnings
```

```powershell
cargo test --workspace
```

```powershell
cargo deny check
```

Depuis la racine :

```powershell
./scripts/test_vector.ps1
```

Si la modification touche la stack, lancer aussi le `scripts/check_phase*.ps1` concerné. La CI refait les contrôles automatiques ([docs/TESTING.md](docs/TESTING.md)).

## Ajouter…

| Quoi | Guide |
|---|---|
| Une source de logs | [README — Ajouter une source de logs](README.md#ajouter-une-source-de-logs) |
| Une règle de détection | [Moteur de détection — Ajouter une règle de détection](docs/DETECTION_ENGINE.md#ajouter-une-règle-de-détection) |
| Une corrélation | [Moteur de détection — Ajouter une corrélation](docs/DETECTION_ENGINE.md#ajouter-une-corrélation) |
| Un playbook | [SOAR — Ajouter un playbook](docs/SOAR.md#ajouter-un-playbook) |

## Messages de commit

Une ligne de titre au présent, préfixée du lot ou du domaine, puis le détail :

```text
Lot 0 : CI, audit des dépendances et scan des images

- ...
```

Mettre à jour `CHANGELOG.md` dans la même pull request.

## Licences

Ne pas copier de code depuis un projet sous licence incompatible (GPL, AGPL, SSPL, Elastic License, BSL) ; s'en inspirer seulement. Les règles reprises de SigmaHQ gardent leur attribution (licence DRL 1.1). Voir [docs/LICENCES.md](docs/LICENCES.md).
