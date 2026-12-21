# Licences

> Vérifié le 2026-12-14 (API GitHub, fichiers de licence, `cargo deny`). Analyse des dépôts de référence : [REPOSITORY_ANALYSIS.md](REPOSITORY_ANALYSIS.md).

## 1. Licence du projet

Le workspace Rust déclare **MIT** (`engine/Cargo.toml`, `license = "MIT"`).

**⚠️ À régulariser :** le dépôt n'a **pas de fichier `LICENSE`** à la racine. Sans ce fichier, le code n'est pas clairement sous licence pour un lecteur. Ajouter un `LICENSE` MIT (avec le titulaire du copyright) est une décision du propriétaire du dépôt.

## 2. Dépendances Rust (compilées dans les binaires)

Contrôlées par `cargo deny check licenses` (configuration : `engine/deny.toml`), en CI à chaque push.

- **Licences autorisées :** MIT, Apache-2.0 (avec ou sans LLVM-exception), BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0, Zlib, 0BSD, CDLA-Permissive-2.0. Toutes permissives et compatibles avec MIT.
- **Interdites de fait :** toute licence absente de cette liste (GPL, AGPL, SSPL, etc.) fait échouer la CI.
- **Provenance :** crates.io uniquement.
- Moteur Sigma : [rsigma](https://github.com/timescale/rsigma), MIT, version épinglée.

## 3. Composants exécutés à côté (non liés au code)

Ces logiciels tournent dans leurs propres conteneurs, à partir de leurs images officielles ; le projet ne les modifie pas et ne les redistribue pas.

| Composant | Licence | Rôle |
|---|---|---|
| OpenSearch, OpenSearch Dashboards | Apache-2.0 | Stockage, recherche, dashboards |
| NATS Server, CLI `nats` | Apache-2.0 | Bus de messages |
| Vector | MPL-2.0 | Collecte et normalisation |
| Prometheus | Apache-2.0 | Métriques |
| Grafana (lot 13a, profil `observability`) | AGPL-3.0 | Tableaux de bord d'exploitation (image officielle non modifiée) |
| Ollama (lot 12, profil `ai`) | MIT | Serveur du modèle de langage local |
| Modèle `qwen3:4b` (lot 12) | Apache-2.0 | Assistant SOC (poids téléchargés par `pull_model.ps1`) |
| Mailpit | MIT | SMTP du lab |
| Suricata | GPL-2.0 | IDS du lab |
| nginx | BSD-2-Clause | Serveur web victime |
| nftables, ulogd2, rsyslog, OpenSSH, auditd | Licences libres des paquets Debian/Alpine (GPL pour plusieurs) | Lab |
| nmap, hydra | Licences propres (nmap : NPSL ; hydra : AGPL-3.0) | Attaquant du lab, usage local uniquement |

Outils de vérification utilisés seulement en CI ou à la main, jamais déployés : Trivy (Apache-2.0, scans et SBOM), kubectl (Apache-2.0), kubeconform (Apache-2.0), k3s (Apache-2.0, cluster jetable de validation des manifestes Kubernetes).

Utiliser un programme GPL ou AGPL dans un conteneur séparé, sans le modifier ni le lier, n'impose pas cette licence au code du projet. **Ceci n'est pas un avis juridique.**

## 4. Contenus de détection et données

| Contenu | Licence | Obligation |
|---|---|---|
| Spécification Sigma | Domaine public | — |
| Règles issues de SigmaHQ | Detection Rule License 1.1 | **Conserver l'attribution** dans chaque règle (fait) |
| MITRE ATT&CK (`rules/attack/enterprise-attack.json`) | Conditions d'utilisation de MITRE | Mention de copyright reproduite : champ `attribution` du fichier (vérifié) |
| Règles ET Open (téléchargées dans l'image Suricata, non versionnées) | Conditions de Proofpoint | **Non vérifié** dans ce dépôt : à contrôler avant toute redistribution d'image |
| OTRF Security-Datasets (`scripts/fetch_datasets.ps1`) | MIT | Téléchargés, non versionnés |
| Échantillons `tests/samples/` | Synthétiques, écrits pour le projet | — |

## 5. Dépôts de référence

Aucun code n'a été copié. Règles : [REPOSITORY_ANALYSIS.md](REPOSITORY_ANALYSIS.md#règles-dusage-retenues). Points d'attention :
- `kpulik/autosiem` n'a **aucune licence** : idées seulement.
- `ooandychen/aisoc` se dit MIT mais est un fork de `beenuar/AiSOC` (AGPL-3.0) : considéré comme AGPL.
- Elastic detection-rules et Security Onion : Elastic License 2.0 ; Graylog : SSPL ; Terraform : BSL 1.1. Aucun contenu repris.
