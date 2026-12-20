# Moteur de détection (Detection-as-Code)

Le moteur (`siem-engine`) applique des **règles Sigma** standard aux événements normalisés en ECS, puis les corrèle, les enrichit et leur donne un score de risque expliqué. Les règles vivent dans le dépôt, sont testées par `cargo test` et sont relues à chaud.

```mermaid
flowchart LR
  E[Événement ECS<br/>NATS events.*] --> TI[IOC locaux<br/>IP, domaines, SHA-256]
  TI --> S[Sigma<br/>rsigma + pipeline ECS<br/>logsources supplémentaires]
  S --> C[Corrélation à état<br/>NATS KV]
  C --> A[Alertes]
  S --> A
  A --> K[ATT&CK officiel]
  K --> X[TI externe<br/>budget par lot]
  X --> R[Score de risque<br/>facteurs expliqués]
  R --> B[RBA par entité]
  B --> O[OpenSearch + NATS alerts.*]
```

| Étape | Document |
|---|---|
| Normalisation ECS et brut conservé | [DATA_SCHEMA.md](DATA_SCHEMA.md) |
| Corrélation, état persistant, rechargement, cycle de vie des IOC | [CORRELATION_ENGINE.md](CORRELATION_ENGINE.md) |
| Score de risque et RBA | [RISK_ENGINE.md](RISK_ENGINE.md) |
| Couverture ATT&CK | [COVERAGE.md](COVERAGE.md) (généré) |
| Mesures de qualité et de performance | [BENCHMARKS.md](BENCHMARKS.md) |

## 1. Règles

| Dossier | Contenu |
|---|---|
| `rules/sigma/<domaine>/*.yml` | Règles de détection Sigma (Linux, Windows, cloud, réseau, web, threat intel, génériques) |
| `rules/sigma/correlation/*.yml` | Règles de corrélation Sigma (`event_count`, `value_count`, `temporal`, `temporal_ordered`) |
| `rules/mappings/ecs.yml` | Pipeline rsigma : noms de champs Sigma → ECS |
| `rules/mappings/logsources.yml` | Logsource d'un événement ECS, et logsources supplémentaires (ex. `category: threat_intel` pour un événement annoté par la TI) |
| `rules/attack/` | Catalogue ATT&CK compact (`siemctl attack-update`), modèle de risque |
| `rules/intel/local_iocs.yml` | IOC locaux |

**Cycle de vie (`status`)** : `experimental`, `test` et `stable` sont chargées ; `deprecated` et `unsupported` ne le sont **pas** (message dans les journaux). Retirer une règle sans la supprimer garde son historique Git et sa trace dans la couverture.

## 2. Tests obligatoires

| Test | Exigence |
|---|---|
| `tests/detection/<règle>/match_*.json`, `nomatch_*.json` | Chaque règle a au moins un cas qui la déclenche et un qui ne la déclenche pas : ajouter une règle sans ses cas fait échouer `cargo test` |
| `tests/correlation/<scénario>/` | `events.json` (NDJSON) + `expect.yml` (alertes attendues par corrélation) ; chaque corrélation a des scénarios positifs et négatifs |
| Matrice Sigma (`siem-sigma/tests/sigma_features.rs`) | Chaque modificateur et forme de condition testés isolément, plus le cycle de vie `status` |
| `siemctl bench evaluate` | Précision, rappel et faux positifs sur le jeu étiqueté et un bruit de fond bénin synthétique, reproductibles (graine fixe) |

Ajouter une règle :

1. écrire `rules/sigma/<domaine>/<nom>.yml` (identifiant UUID, tags `attack.*`, `level`, `falsepositives`) ;
2. ajouter `tests/detection/<nom>/match_*.json` et `nomatch_*.json` (événements ECS) ;
3. `cargo test -p siem-sigma` dans `engine/` ;
4. régénérer la couverture : `cargo run -p siemctl -- coverage --markdown ../docs/COVERAGE.md --navigator ../docs/coverage/attack-navigator-layer.json` ;
5. une fois fusionnée, la règle est relue par le moteur en moins de 30 s, sans redémarrage.

## 3. Alertes

- **Identifiant déterministe** (UUID v5 de la règle, du groupe et de l'événement source) : un retraitement ne crée pas de doublon, ni dans OpenSearch ni dans NATS.
- **Détection réduite au silence** : une détection d'entrée d'une corrélation (`generate: false`) ne produit pas d'alerte seule (ex. chaque échec SSH alimente « bruteforce » sans alerter).
- **Explication** : `siem.risk_factors` (score), `siem.correlation` (type, groupe, valeur, fenêtre, règles agrégées), `threat.*` (ATT&CK officiel), `threat.enrichments` (TI).

## 4. Faux positifs

Mesurés par `siemctl bench evaluate` sur un bruit de fond bénin synthétique (connexions réussies, navigation web, commandes courantes, PowerShell de script, téléchargements légitimes, fautes de frappe rares). Les résultats datés sont dans [BENCHMARKS.md](BENCHMARKS.md) §7. Pistes de réduction déjà en place : silence après déclenchement, détections d'entrée silencieuses, RBA qui exige plusieurs règles distinctes, IOC qui vieillissent.

**Exemple mesuré (lots 9 et 10).** Au lot 9, « Échec d'authentification SSH » alertait à chaque échec : 55 alertes `low` sur 5 000 événements bénins (une par faute de frappe), précision globale de 39,6 %. Au lot 10, cette règle devient l'entrée de la détection statistique « Pic d'échecs SSH sur un serveur », qui la réduit au silence : **0 alerte** sur le même bruit (même graine), **précision 100 %, rappel 100 %** (69 cas et 15 scénarios étiquetés). Les attaques d'une même adresse restent couvertes par la corrélation « bruteforce ».

## 5. Détections statistiques (lot 10)

Deux types déterministes, à côté de Sigma, dans `rules/statistical/*.yml`. Comme une corrélation, une règle statistique s'appuie sur une **règle Sigma d'entrée** (quels événements comptent) et sur des champs de **regroupement** (l'entité) ; par défaut, elle réduit sa règle d'entrée au silence (`silence_input: true`).

| Type | Déclenche quand | Paramètres |
|---|---|---|
| `new_term` | une valeur de `field` n'a jamais été vue pour l'entité, après une période d'apprentissage | `field`, `learning_minutes`, `forget_days` |
| `spike` | la tranche courante dépasse `min_count` ET la moyenne des tranches précédentes + `threshold_sigma` écarts types | `bucket_minutes`, `history_buckets`, `threshold_sigma`, `min_count` |

```yaml
id: 3b9f6c20-8e1d-4a57-b2f4-91d0c7a6e5b8
title: Pic d'échecs d'authentification sur un compte
type: spike
level: medium
tags: [attack.credential-access, attack.t1110]
input: af77814d-d2b8-447a-a0e5-864ab4050b9f   # auth_failure_any (règle Sigma)
group_by: [user.name]
bucket_minutes: 5
history_buckets: 12
threshold_sigma: 3
min_count: 10
```

| Règle livrée | Type | Entrée | Entité |
|---|---|---|---|
| Connexion d'un compte depuis une adresse jamais vue | `new_term` (24 h d'apprentissage) | `auth_success_any` | compte |
| Exécutable jamais lancé sur cet hôte | `new_term` (24 h) | `process_start_any` (nouvelle règle de base) | hôte |
| Pic d'échecs d'authentification sur un compte | `spike` (5 min, 12 tranches, 3σ, 10 au moins) | `auth_failure_any` | compte |
| Pic d'échecs SSH sur un serveur | `spike` (5 min, 12 tranches, 3σ, 20 au moins) | `lnx_ssh_auth_failure` | hôte |

- **Explication** : l'alerte porte la valeur nouvelle et le nombre de valeurs connues (`new_term`), ou le compte de la tranche, la moyenne, l'écart type et le seuil (`spike`) ; `rule.ruleset` = `statistical`.
- **Temps** : celui des événements, comme la corrélation. **État** : persisté dans l'instantané NATS KV (`statistics`), repris au redémarrage pour les règles inchangées ; rechargement à chaud avec les autres règles.
- **Contrôles au chargement** : type et paramètres validés, identifiants uniques, règle d'entrée connue du détecteur ; sinon, le moteur refuse la règle.
- **Tests** : `tests/statistical/<scénario>/` (`events.json` + `expect.yml`) ; chaque règle statistique doit avoir un scénario positif **et** un négatif (`cargo test -p siem-correlate --test statistical`).
- **Limites** : l'apprentissage de 24 h des `new_term` est plus long que le bruit de fond synthétique de l'évaluation (2,8 h) ; leur taux de faux positifs réel dépend des habitudes du parc (postes nomades, mises à jour), non mesuré ici. Pas de saisonnalité (jour, nuit, semaine) dans les `spike`.

## 6. Référence détaillée (déplacée du README au lot 9)

### Le moteur de détection (Rust)

Workspace Cargo dans `engine/` :

| Crate | Rôle |
|---|---|
| `siem-core` | Types partagés : l'événement ECS typé (`serde`), l'alerte ECS, les niveaux |
| `siem-sigma` | Chargement des règles, mapping Sigma → ECS, calcul du logsource, évaluation. C'est une façade autour de [`rsigma`](https://github.com/timescale/rsigma) |
| `siem-engine` | Le binaire : consommateur JetStream, écriture `_bulk` dans OpenSearch, publication sur `alerts.<niveau>`, métriques Prometheus |
| `siem-notify` | Notifications : routage, regroupement, Discord, email |
| `siem-soar` | Réponse : playbooks, modes, API de validation, journal, retour arrière |
| `lab-agent` | Agent de réponse compilé dans l'image de la victime : exécute les actions, sans shell |
| `siemctl` | Outil en ligne de commande : rejeu, mise à jour ATT&CK, validation SOAR |

**Garantie « au moins une fois ».** Un lot d'événements n'est acquitté auprès de NATS qu'après l'écriture de ses alertes. En cas d'échec, il est rendu à NATS et retraité. Les identifiants d'alerte sont déterministes (UUID v5 de la règle et de l'événement), donc un retraitement ne crée jamais de doublon.

**Pourquoi `rsigma` ?** Trois crates ont été évaluées sur les règles et les cas de test du dépôt :
- `rsigma` donne les 12 verdicts corrects sur 12. Il accepte les pipelines de mapping au format pySigma et sait évaluer des corrélations.
- `sigma-rust` donne 10 verdicts corrects sur 12 : il ne sait pas tester un champ de type tableau, comme `event.category: ["authentication"]` en ECS.

La version est épinglée (`=0.31.0`) et la crate est isolée derrière `siem-sigma`.

**Développer sur Windows** (Rust 1.100.1, épinglé par `engine/rust-toolchain.toml`) :

```powershell
cd engine; cargo test; cargo clippy --all-targets -- -D warnings; cargo fmt --all -- --check
```

Pour lancer le moteur hors Docker, contre la stack démarrée, il faut d'abord arrêter le conteneur, sinon les deux instances se partageraient les messages :

```powershell
docker compose stop siem-engine
```

Puis, depuis le dossier `engine` :

```powershell
$env:NATS_URL='nats://127.0.0.1:4222'; $env:OPENSEARCH_URL='https://127.0.0.1:9200'; $env:SIEM_RULES_ROOT='..\rules'; $env:LOG_FORMAT='text'; $env:NATS_PASSWORD=(Select-String -Path ..\.env -Pattern '^NATS_ENGINE_PASSWORD=(.*)').Matches.Groups[1].Value; $env:OPENSEARCH_PASSWORD=(Select-String -Path ..\.env -Pattern '^OPENSEARCH_ADMIN_PASSWORD=(.*)').Matches.Groups[1].Value; cargo run -p siem-engine
```

**Vérification de bout en bout :** `./scripts/check_phase2.ps1`.

### Ajouter une règle de détection

1. **Écrire la règle** dans `rules/sigma/<plateforme>/<nom>.yml`, au [format Sigma](https://sigmahq.io/docs/basics/rules.html). Plusieurs champs sont obligatoires ici :
   - `id` : un UUID, qui sert d'identifiant stable aux alertes ;
   - `level` : il donne la sévérité de l'alerte ;
   - `logsource` ;
   - les tags `attack.<tactique>` et `attack.t<numéro>`, qui alimentent `threat.*` dans l'alerte.
2. **Choisir les noms de champs.** Deux possibilités :
   - les champs **Sigma standard** (`CommandLine`, `Image`, `User`…), traduits en ECS par `rules/mappings/ecs.yml`. Si un champ manque dans ce fichier, il faut l'y ajouter ;
   - ou directement des champs **ECS** (`event.outcome`, `source.ip`…), qui traversent le mapping sans être modifiés.
3. **Vérifier que le logsource est calculé.** Le moteur ne compare une règle qu'aux événements dont le logsource est compatible, et ce logsource est calculé avec `rules/mappings/logsources.yml`. Pour un nouveau type de source, il faut y ajouter une entrée.
4. **Écrire les tests** dans `tests/detection/<nom>/` :
   - au moins un `match_*.json`, un événement ECS qui doit déclencher la règle ;
   - au moins un `nomatch_*.json`, un événement proche qui ne doit pas la déclencher.

   **`cargo test` échoue si une règle n'a pas ses deux types de tests.**
5. **Valider et recharger :**

```powershell
cd engine; cargo test -p siem-sigma
```

```powershell
docker compose restart siem-engine
```

Les règles sont montées en lecture seule dans le conteneur : pas besoin de reconstruire l'image.

Si une règle est invalide, n'a pas d'`id`, ou a le même `id` qu'une autre, **le moteur refuse de démarrer.** Une règle perdue sans bruit serait un angle mort. L'erreur se lit avec `docker compose logs siem-engine`.

### Corrélation, ATT&CK et threat intel

#### Corrélation avec état (`siem-correlate`)

Les règles de corrélation suivent la [spécification Sigma](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md) et sont rangées dans `rules/sigma/correlation/`. Leur **lecture** est confiée à `rsigma-parser`, qui gère ce format standard. Le **moteur à état**, lui, est écrit dans `siem-correlate` : c'est la partie maison.

| Type | Ce qui est compté, par entité (`group-by`) | Règle du lab |
|---|---|---|
| `event_count` | Le nombre de déclenchements dans la fenêtre | `bruteforce_auth` : 5 échecs d'authentification en 5 min, par `source.ip`, toutes sources confondues |
| `value_count` | Le nombre de valeurs **distinctes** d'un champ | `port_scan_firewall` : 20 ports distincts refusés en 1 min |
| `temporal_ordered` | Des règles vues **dans l'ordre** | `bruteforce_then_success` : un bruteforce **puis** une connexion réussie, en 15 min |
| `temporal` | Des règles vues dans n'importe quel ordre | (disponible) |

Les choix de comportement :

- **Le temps de référence est celui de l'événement** (`@timestamp`). Un rejeu ou un retard de traitement est donc corrélé correctement.
- **Une règle de base reste muette** quand une corrélation la référence avec `generate: false` (la valeur par défaut). C'est le cas de `auth_failure_any`, `auth_success_any` et `firewall_connection_denied` : un échec isolé ne produit pas d'alerte.
- **Une corrélation émet toujours son alerte**, même quand une autre la référence (chaînage). L'alerte « bruteforce » reste utile seule.
- **Un groupe qui vient de se déclencher se tait pendant une fenêtre.** Une attaque qui dure 10 minutes donne deux alertes de bruteforce, et non une tous les 5 échecs.
- **La mémoire est bornée** : au plus `CORRELATION_MAX_GROUPS` groupes (100 000 par défaut), et les fenêtres expirées sont purgées. On le surveille avec les métriques `siem_correlation_groups` et `siem_correlation_groups_dropped`.
- **Limite connue : l'état est en mémoire.** Un redémarrage du moteur repart de zéro. Et si un lot est retraité après un échec d'écriture, ses événements peuvent être comptés deux fois. La phase 7 pourra persister l'état dans NATS KV.

Les scénarios de test sont dans `tests/correlation/<scénario>/` : un fichier `events.json` et un fichier `expect.yml`. Ils incluent des cas négatifs : des échecs trop espacés dans le temps, des échecs venant de 8 IP différentes, et le même port refusé 40 fois.

#### MITRE ATT&CK (`siem-attack`)

Chaque alerte reçoit les identifiants, les noms et les URL officiels de ses techniques, sous-techniques et tactiques (champs ECS `threat.*`). Ils viennent du catalogue `rules/attack/enterprise-attack.json` (**ATT&CK v20.1**). Pour régénérer ce catalogue depuis le bundle STIX de MITRE, depuis le dossier `engine` :

```powershell
cargo run -q --release -p siemctl -- attack-update --version 20.1
```

**ATT&CK v20 a réorganisé l'ancienne tactique Defense Evasion :**
- TA0005 s'appelle désormais **Stealth** ;
- la nouvelle tactique **TA0112, Defense Impairment**, regroupe la désactivation des défenses ;
- 149 techniques ont été révoquées. Par exemple, `T1562.008` est devenue `T1685.002`.

Le moteur **traduit automatiquement** les tags anciens des règles communautaires (SigmaHQ) : techniques révoquées et tactiques renommées. En revanche, les règles du dépôt doivent être à jour : un test le vérifie (`cargo test -p siem-attack`).

**Le score de risque** (`event.risk_score`, de 0 à 100) se calcule en partant d'une base qui dépend du niveau de la règle, puis en ajoutant des bonus :

| Facteur | Bonus |
|---|---|
| Une IP de l'alerte est connue comme malveillante | +15 |
| L'alerte vient d'une corrélation | +10 |
| L'alerte touche un actif critique | +10 |

Le total est plafonné à 100. Le modèle et la liste des actifs critiques se règlent dans `rules/attack/risk.yml`. Chaque alerte explique son score dans `siem.risk_factors`.

#### Threat intel (`siem-intel`)

| Source | Utilisation | Configuration |
|---|---|---|
| IOC locaux | Sur **chaque événement**, avant les règles Sigma (sans réseau) | `rules/intel/local_iocs.yml` (adresses ou plages CIDR) |
| AbuseIPDB | Sur les **alertes**, avec un quota de 1 000 requêtes par jour réparti par heure | `ABUSEIPDB_API_KEY` dans `.env` ([clé gratuite](https://www.abuseipdb.com/register)) |
| AlienVault OTX | Sur les **alertes** | `OTX_API_KEY` ([clé gratuite](https://otx.alienvault.com/)) |
| MISP | Sur les **alertes** (une instance MISP existante) | `MISP_URL`, `MISP_API_KEY` |

Un fournisseur dont la clé est vide est désactivé. Le lab fonctionne entièrement avec les seuls IOC locaux.

Les verdicts des fournisseurs externes sont mis en **cache** : 24 h pour une IP malveillante, 6 h pour une IP propre. Ce cache alimente aussi la détection des événements suivants. **Aucune adresse privée, de documentation ou de bouclage n'est jamais envoyée à un tiers.**

Un événement dont une IP est connue reçoit les champs `siem.intel.matched_fields` et, en plus de son logsource habituel, le logsource `category: threat_intel`. Deux règles s'en servent : « connexion **réussie** depuis une IP malveillante » et « connexion sortante vers une IP malveillante ».

**Vérification de bout en bout :** `./scripts/check_phase4.ps1`. Le script lance un vrai bruteforce SSH (hydra) qui trouve le mot de passe, un vrai scan de ports, et rejoue les échantillons Windows, AWS et M365.

### Ajouter une corrélation

1. **Vérifier que les règles d'entrée existent** et qu'elles portent un `name:`. Le plus simple est une règle de base `level: informational`, comme celles de `rules/sigma/generic/`.
2. **Écrire la corrélation** dans `rules/sigma/correlation/<nom>.yml`, avec :
   - un bloc `correlation:` qui précise `type`, `rules`, `group-by`, `timespan` et `condition` (le seuil, plus `field` pour `value_count`) ;
   - un `id`, un `level` et des tags ATT&CK.

   Le moteur **refuse de démarrer** si la corrélation référence une règle inconnue ou utilise un type qu'il ne sait pas évaluer (`value_sum`, `aliases`…).
3. **Ajouter au moins un scénario positif et un scénario négatif** dans `tests/correlation/<scénario>/` : un fichier `events.json` (des événements ECS horodatés) et un fichier `expect.yml` (le nombre d'alertes attendu par corrélation).
4. **Valider, puis recharger le moteur.** Depuis le dossier `engine` :

```powershell
cargo test -p siem-correlate
```

Puis, depuis la racine du dépôt :

```powershell
docker compose restart siem-engine
```

