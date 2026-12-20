# Audit du SIEM de lab — Phase 1

> **Date :** 2026-12-14 · **Commit audité :** `83d2b4e` (Phase 7 : tests et durcissement) · **Périmètre :** tout le dépôt (231 fichiers versionnés).
> **Aucun fichier de code n'a été modifié pour cet audit.**

Légende utilisée dans tout le document :

- **[V] vérifié** : constaté en lisant le code ou la configuration, ou en exécutant une commande (le fichier est cité).
- **[H] hypothèse** : déduction plausible, **non démontrée** (pas de test, pas de mesure). À valider avant d'agir.

Documents associés :

- [REPOSITORY_ANALYSIS.md](REPOSITORY_ANALYSIS.md) : les 46 dépôts de référence, plus la dépendance `rsigma` (disponibilité, licence, maintenance, ce qu'on en retient).
- [FEATURE_MATRIX.md](FEATURE_MATRIX.md) : la matrice comparative et la liste priorisée des améliorations (P0 à P4).

---

## 1. Synthèse

Le projet est **plus mûr qu'un SIEM de lab typique**. Il a une vraie chaîne de bout en bout (collecte → ECS → bus → détection Sigma → corrélation → ATT&CK → TI → risque → notification → SOAR avec validation humaine), un moteur Rust propre et testé, et un durcissement de sécurité réfléchi (CA du lab, comptes de service à moindre privilège, secrets en fichiers, conteneurs sans capacités, SOAR en `dry-run` par défaut).

**Il ne faut donc pas le réécrire.** Les manques sont ailleurs :

| Axe | Constat principal |
|---|---|
| **Sécurité** | L'API SOAR repose sur **un jeton unique partagé** ; le nom d'analyste est saisi librement, donc les décisions ne sont pas imputables. Les canaux SOAR → agent et rejeu → Vector sont en **HTTP clair sur le réseau où vit l'attaquant**. Les comptes NATS de Vector et du moteur ont des droits d'**administration JetStream**. |
| **Fiabilité** | **Aucune sauvegarde** (pas de dépôt de snapshots OpenSearch). **Aucune alerte d'exploitation** (Prometheus sans règles ni Alertmanager). Les appels de threat intel externes sont **attendus en ligne** dans la boucle de détection. |
| **Fonctionnel SOC** | **Pas de cycle de vie d'alerte** (statut, assignation, faux positif) ni de **gestion d'incident**. Pas d'API de recherche ou d'interface d'analyste propre en dehors d'OpenSearch Dashboards. |
| **DevSecOps** | **Aucune CI** (`.github/` absent). Les contrôles qualité (tests, clippy, fmt) n'existent que sur le poste. Pas d'audit de dépendances, pas de scan d'images, pas de SBOM. |
| **IA** | **Inexistante** dans le code (aucune dépendance ni module). C'est un chantier neuf, à bâtir **à côté** du moteur déterministe, jamais à sa place. |
| **Documentation** | Un README très complet (~700 lignes) mais monolithique ; `docs/` est vide ; pas de `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, ni d'ADR. |

---

## 2. Méthode

1. Lecture de l'arborescence complète (`git ls-files`), du README, de `LEARNING.md`, de `docker-compose.yml`, de `.env.example` et des configurations (`config/`, `collectors/`, `dashboards/`, `rules/`, `playbooks/`).
2. Lecture du code Rust des crates clés : `siem-engine` (`main.rs`, `pipeline.rs`), `siem-soar` (`api.rs`, `soar.rs`), `lab-agent` (`main.rs`), `siem-intel` (`lib.rs`), `siem-sigma` (`detector.rs`), `siem-correlate` (`engine.rs`), `siem-core` (`alert.rs`).
3. Exécution des contrôles disponibles (résultats en §6).
4. Interrogation de l'API GitHub pour les 46 dépôts de référence (et `rsigma`) : existence, licence, archivage, dernière activité, puis vérification de l'existence des fichiers cités (voir [REPOSITORY_ANALYSIS.md](REPOSITORY_ANALYSIS.md)).

**Non fait dans cette phase** (et donc non affirmé ici) : démarrage de la stack Docker, exécution des scripts `check_phase*.ps1`, mesures de performance, tests d'intrusion. Aucune affirmation de performance de ce document n'est un résultat de benchmark.

---

## 3. Architecture actuelle (telle que vérifiée)

```mermaid
flowchart LR
  subgraph Lab["Réseau siem-lab (internal)"]
    VL[victim-linux<br/>sshd · rsyslog · auditd rejoué · lab-agent :7070]
    WEB[nginx]:::shared
    FW[nftables + ulogd]:::shared
    SUR[Suricata]:::shared
    ATK[attacker<br/>nmap · hydra]
  end
  REP[siemctl replay<br/>Windows · CloudTrail · M365] -->|HTTP basic :8080| V
  VL & WEB -->|syslog| V[Vector<br/>VRL → ECS 8.17]
  FW & SUR -->|fichiers JSON| V
  V -->|_bulk, buffer disque| OS[(OpenSearch 3.10<br/>siem-events-*)]
  V -->|events.module| N[(NATS JetStream<br/>EVENTS 24h / 1 Go)]
  N --> E[siem-engine Rust<br/>IOC locaux → Sigma rsigma → corrélation<br/>→ ATT&CK v20 → TI externe → risque]
  E -->|siem-alerts-*| OS
  E -->|alerts.niveau| N2[(ALERTS 7j)]
  N2 --> NT[siem-notify<br/>Discord · email]
  N2 --> S[siem-soar<br/>playbooks · modes]
  S -->|HTTP + Bearer| VL
  S -->|siem-soar-actions| OS
  H[Analyste] -->|Basic, jeton partagé :9102| S
  OS --> OSD[OpenSearch Dashboards<br/>4 dashboards as code]
  E & NT & S & V -->|/metrics| P[Prometheus<br/>sans règles d'alerte]
  classDef shared fill:#eee,stroke:#999
```

Les briques nommées sur ce schéma existent et sont branchées **[V]** (`docker-compose.yml`, `collectors/vector/conf.d/vector.yaml`, `engine/crates/*`).

### Inventaire

| Élément | Quantité | Source |
|---|---|---|
| Crates Rust | 10 (`siem-core`, `siem-sigma`, `siem-correlate`, `siem-attack`, `siem-intel`, `siem-engine`, `siem-notify`, `siem-soar`, `siemctl`, `lab-agent`) | `engine/Cargo.toml` |
| Lignes Rust | ≈ 9 350 (src + tests) | `wc -l` |
| Règles Sigma de détection | 15 (+ 3 corrélations) | `rules/sigma/**` |
| Cas de test de détection | 57 fichiers `match_*` / `nomatch_*` | `tests/detection/` |
| Scénarios de corrélation | 7 | `tests/correlation/` |
| Sources normalisées | Linux (syslog, auth, auditd), Windows (Sysmon/Security rejoués), CloudTrail, M365, nginx, nftables, Suricata | `collectors/vector/conf.d/` |
| Playbooks | 3 (`block_ip`, `disable_account`, `isolate_host`) | `playbooks/` |
| Services Compose | 17 | `docker-compose.yml` |

---

## 4. Points forts vérifiés

Ces points sont **à préserver** pendant toute évolution.

| # | Point fort | Preuve |
|---|---|---|
| A1 | **Livraison « au moins une fois » sans doublon d'alerte** : ACK NATS seulement après écriture ; ID d'alerte UUID v5 (règle + séquence) ; `Nats-Msg-Id` sur la publication des alertes | `siem-engine/src/main.rs` (`process_batch`, `deliver`) |
| A2 | **Démarrage refusé** si une règle est invalide, sans `id` ou dupliquée | `siem-sigma/src/detector.rs` |
| A3 | **Detection-as-code imposé** : `cargo test` échoue si une règle n'a pas un cas positif **et** un cas négatif | `siem-sigma/tests/detection.rs` |
| A4 | **Moteur Sigma éprouvé et isolé** : `rsigma` épinglé `=0.31.0` derrière une façade | `engine/Cargo.toml`, `siem-sigma` |
| A5 | **Corrélation Sigma standard** (event_count, value_count, temporal, temporal_ordered), temps de l'événement, silence après déclenchement, mémoire bornée | `siem-correlate` |
| A6 | **ATT&CK v20.1** généré depuis le bundle STIX officiel, traduction des techniques révoquées | `siem-attack`, `siemctl attack-update` |
| A7 | **Confidentialité de la TI** : aucune IP privée/doc/bouclage envoyée à un tiers ; quotas ; cache positif/négatif | `siem-intel/src/privacy.rs` |
| A8 | **TLS vérifié vers OpenSearch** avec une CA du lab, clés hors git, volume découpé par besoin | `config/init/certs.sh`, `docker-compose.yml` |
| A9 | **Comptes OpenSearch à moindre privilège** et suppression des comptes de démo | `config/init/init.sh` |
| A10 | **Secrets en fichiers** (`/run/secrets`), jamais en variables pour Vector ; `.env` ignoré | `docker-compose.yml`, `.gitignore` |
| A11 | **Conteneurs maison durcis** : non root, `cap_drop: ALL`, `no-new-privileges`, ports sur `127.0.0.1` | `docker-compose.yml`, `engine/Dockerfile` |
| A12 | **SOAR prudent** : mode effectif = min(playbook, plafond global), `dry-run` par défaut, cibles validées deux fois, **aucun shell**, cibles protégées, journal persistant | `siem-soar/src/soar.rs`, `lab-agent` |
| A13 | **Page SOAR** : en-tête anti-CSRF, données injectées par `textContent` (test qui interdit `innerHTML`) | `siem-soar/src/api.rs` |
| A14 | **Anti-fatigue** : routage par niveau, déduplication, regroupement | `siem-notify` |
| A15 | **Dashboards as code** et **rétention ISM** | `dashboards/` |
| A16 | **Réseau du lab `internal`** et script d'attaque qui refuse toute cible hors lab | `docker-compose.yml`, `scripts/simulate_attacks.sh` |

---

## 5. Constats détaillés

Chaque constat a un identifiant réutilisé dans [FEATURE_MATRIX.md](FEATURE_MATRIX.md).
Gravité : **Critique / Élevée / Moyenne / Faible**, évaluée **dans le modèle de menace du lab** (un attaquant actif est présent sur `siem-lab`).

### 5.1 Sécurité

#### SEC-01 — Décisions SOAR non imputables, pas de RBAC · Élevée · [V]

- **Fichier :** `engine/crates/siem-soar/src/api.rs`, fonction `authenticate`.
- **Constat :** un seul secret, `SOAR_API_TOKEN`, ouvre toutes les routes. En Basic, **le nom d'utilisateur est libre** et devient la signature de la décision. Quiconque connaît le jeton peut approuver « au nom de » n'importe qui. Il n'y a ni rôles (lecture / approbation / administration), ni principe des quatre yeux.
- **Risque :** non-répudiation nulle ; journal d'audit trompeur.
- **Piste :** comptes nominatifs (hachage Argon2id) ou OIDC, rôles `viewer` / `responder` / `admin`, approbateur ≠ demandeur pour `isolate_host`. Voir FEATURE_MATRIX, P0-1.
- **Statut (lot 4, 2026-12-17) :** traité. Comptes nominatifs (Argon2id), jetons personnels, rôles, deux approbateurs distincts pour `isolate_host`, décision signée par l'identité authentifiée. Vérifié par `check_phase6.ps1`.

#### SEC-02 — Canaux en clair sur le réseau de l'attaquant · Élevée · [V] + [H]

- **Fichiers :** `lab-agent/src/main.rs` (HTTP :7070, `Authorization: Bearer`), `collectors/vector/conf.d/vector.yaml` (`replay_http`, Basic sur :8080), `docker-compose.yml` (service `attacker` sans `cap_drop`).
- **[V]** Ces deux canaux sont en HTTP sans TLS et traversent le réseau `siem-lab`, où se trouve le conteneur `attacker` avec les capacités par défaut de Docker (dont `NET_RAW`, nécessaire à `nmap -sS`).
- **[H]** Une usurpation ARP sur le pont Docker permettrait à l'attaquant d'intercepter le jeton de l'agent ou le mot de passe de rejeu, puis d'injecter de faux logs ou de piloter l'agent (le contrôle d'adresse source de l'agent ne protège pas d'une usurpation d'IP au niveau 2). **Non démontré** ; à tester dans le lab.
- **Piste :** mTLS avec la CA du lab existante (`certs-init`) pour SOAR ↔ agent et rejeu → Vector. P0-2.
- **Statut (lot 3, 2026-12-16) :** traité. Agent en HTTPS à certificat client obligatoire (identité `siem-soar`), rejeu en HTTPS. Vérifié dans le lab : sans certificat client, l'agent rompt la poignée de main (alerte TLS « certificate required ») et ne répond plus en HTTP. L'hypothèse d'interception par usurpation ARP **n'a pas été testée** ; elle est désormais sans objet pour ces deux canaux, chiffrés. Restent en clair : syslog du lab (DEBT-11) et l'API SOAR :9102 (DEBT-12).

#### SEC-03 — Comptes NATS trop larges · Moyenne · [V]

- **Fichier :** `config/nats/nats-server.conf`.
- **Constat :** `vector` et `engine` peuvent publier sur `$JS.API.>`, c'est-à-dire **administrer JetStream** (supprimer ou purger un stream, créer des consommateurs). Un Vector compromis pourrait effacer le stream `EVENTS`. `engine` a aussi `$KV.>` sans usage actuel dans le code.
- **Autre constat [V] :** `config/init/init.sh` crée les streams avec le compte **engine**, et passe son mot de passe **en argument de ligne de commande** (`nats --password …`), visible dans la liste des processus du conteneur d'init.
- **Piste :** compte `nats-admin` réservé à `siem-init` ; restreindre `vector` à `events.>` plus les sujets d'API JetStream strictement nécessaires à la publication **[H : liste exacte à établir par test]** ; mot de passe via fichier de contexte `nats`. P0-3.

#### SEC-04 — NATS non chiffré · Moyenne · [V] (limite documentée)

- Documenté dans le README (« Limites connues »). NATS n'écoute que sur le réseau backend et `127.0.0.1`. La CA du lab permettrait TLS sans nouvelle brique. P0-2.
- **Statut (lot 3, 2026-12-16) :** traité. TLS 1.3 et certificat client exigé pour tous les clients (`verify: true`), mot de passe conservé ; contrôlé par `check_phase7.ps1`.

#### SEC-05 — Compte `admin` OpenSearch partagé ; Dashboards en HTTP · Moyenne · [V] (limite documentée)

- `dashboards-init` utilise le mot de passe admin ; les humains aussi. OpenSearch Dashboards est servi en HTTP (lié à `127.0.0.1`). Pas de comptes nominatifs ni de rôles analyste / lecteur.
- **Piste :** rôles OpenSearch `soc_analyst` (lecture `siem-*`), `soc_engineer` ; option OIDC plus tard. P0-1.

#### SEC-06 — Journal SOAR modifiable par le service lui-même · Moyenne · [V]

- `siem_soar` a `crud` sur `siem-soar-actions` (`init.sh`, `writer_role`). Le service qui agit peut donc réécrire l'historique de ses propres actions. Le journal d'audit OpenSearch est actif (`plugins.security.audit.type: internal_opensearch`) mais stocké dans le même cluster, effaçable par `admin`.
- **Piste :** journal append-only (index en `create` seulement + chaînage de hachés), export périodique vers un stockage séparé. P0-5.
- **Statut (lot 4, 2026-12-17) :** partiellement traité. Journal `siem-audit` chaîné par SHA-256, vérifiable (`siemctl audit verify`) ; le SOAR ne peut ni le supprimer ni le modifier par `_update`. Un écrasement complet reste possible (pas de droit « création seule » dans OpenSearch) mais est détecté. `siem-soar-actions` reste modifiable par le SOAR : c'est la vue « état courant », le journal chaîné fait foi (DEBT-15).
- **Statut (lot 6b, 2026-12-20) :** traité pour le journal d'audit. Une seule chaîne en service, dans PostgreSQL (déclencheurs refusant `UPDATE`, `DELETE`, `TRUNCATE`) ; le SOAR y écrit seulement par l'écoute interne de `siem-api`, sous son propre nom, et n'a plus aucun droit sur `siem-audit`, figé. Reste : ancre de la tête hors de la base (DEBT-15).

#### SEC-07 — Intégrité et conservation du brut · Moyenne · [V]

- Aucune occurrence de `event.original` dans `collectors/` ; le brut n'est conservé que dans `message` pour le syslog. Pour CloudTrail, M365 et Windows, le JSON d'origine n'est pas gardé tel quel **[V : grep]**. Aucun hachage ni signature des événements.
- **Piste :** `event.original` systématique (borné en taille), `event.hash` (SHA-256) calculé dans Vector, `event.ingested`. P1-2.
- **Statut (lot 5, 2026-12-19) :** traité pour la conservation : `event.original` (32 Kio au plus), `event.hash`, `event.ingested` sur toutes les sources ([DATA_SCHEMA.md](DATA_SCHEMA.md)). `event.hash` sert à la déduplication, pas de preuve d'intégrité (un document reste réinscriptible par Vector).

#### SEC-08 — Comparaison de jeton qui révèle la longueur · Faible · [V]

- `same()` (`api.rs`, `lab-agent/src/main.rs`) retourne immédiatement si les longueurs diffèrent. Aucun **rate limiting** sur :9102. Impact faible (jeton ≥ 16 caractères, port local), mais correctif trivial (comparer des hachés, crate `subtle`, limiter les essais).

#### SEC-09 — Pas de chaîne d'approvisionnement contrôlée · Élevée · [V]

- Pas de CI, pas de `cargo audit` / `cargo deny`, pas de scan d'images (Trivy), pas de SBOM, images de base épinglées par **tag** et non par **digest**. Les vérifications de secrets versionnés existent (`check_phase7.ps1`) mais seulement en local.
- **Piste :** GitHub Actions minimal. P0-4.

### 5.2 Fiabilité et performance

#### REL-01 — Aucune sauvegarde ni restauration · Élevée · [V]

- Aucun dépôt de snapshots (`path.repo`, `_snapshot`) n'est configuré : seuls apparaissent les privilèges de restauration dans `opensearch.yml`. Pas de procédure de restauration documentée ni testée. Le journal SOAR (« source de vérité ») n'est pas sauvegardé.
- **Piste :** dépôt `fs` sur un volume dédié, politique SM (Snapshot Management) d'OpenSearch, script de restauration testé. P0-6.

#### REL-02 — Pas d'alerting d'exploitation · Élevée · [V]

- `config/prometheus/prometheus.yml` ne déclare ni `rule_files` ni Alertmanager. Une source muette, un retard de consommation NATS ou un stream presque plein ne déclenchent rien (le dashboard « Santé » le montre, mais personne n'est prévenu).
- **Piste :** règles Prometheus (source muette, lag, erreurs de sortie, groupes de corrélation abandonnés) routées vers `siem-notify` ou Alertmanager. P0-7.

#### REL-03 — Threat intel externe dans le chemin critique · Moyenne · [V] + [H]

- **[V]** `Pipeline::enrich` appelle `ThreatIntel::enrich_alert` pour chaque alerte, **séquentiellement**, dans la boucle de traitement des lots ; chaque appel a un délai maximal de 10 s (`pipeline.rs`, `siem-intel/src/lib.rs`).
- **[H]** Un fournisseur lent bloque la détection de tous les événements suivants (blocage en tête de file). Les quotas et le cache limitent l'effet ; **non mesuré**.
- **Piste :** budget global de temps par lot, appels concurrents bornés, ou enrichissement asynchrone dans un étage séparé (l'alerte part tout de suite, une mise à jour suit). P1-8.

#### REL-04 — État de corrélation et de regroupement en mémoire · Moyenne · [V] (limite documentée)

- Un redémarrage perd les fenêtres ; un lot renvoyé (NAK) peut être compté deux fois. Les règles ne sont pas rechargées à chaud : modifier une règle impose un redémarrage, donc une perte d'état.
- **Piste :** NATS KV (déjà dans la stack) pour l'état, rechargement à chaud des règles sur signal. P1-6.
- **Statut (lot 8, 2026-12-20) :** traité pour la corrélation. Instantané dans NATS KV repris au démarrage, point de reprise par lot (plus de double comptage d'un lot renvoyé), rechargement à chaud des règles en conservant les groupes inchangés ; vérifié sur le lab (redémarrage au milieu d'un bruteforce, `check_engine.ps1`). Reste : groupes de `siem-notify` (DEBT-22).

#### REL-05 — Doublons possibles en entrée du moteur · Faible · [V]

- Vector publie sur NATS **sans** `Nats-Msg-Id` ; une réémission de Vector produit un doublon que la corrélation compte deux fois. Le sink NATS de Vector **sait** poser cet en-tête (`jetstream.headers.message_id`, vérifié dans `vectordotdev/vector` `src/sinks/nats/config.rs`).
- **Piste (rapide) :** calculer une empreinte dans VRL et la passer en `message_id`. P1-3.
- **Statut (lot 5, 2026-12-19) :** traité. `Nats-Msg-Id` et `_id` OpenSearch = `event.hash` ; vérifié sur le lab (deux envois, un document, un événement analysé).

#### REL-06 — Perte silencieuse possible sur le bus · Moyenne · [V] + [H]

- Le stream `EVENTS` est créé avec `--discard old`, 24 h et 1 Go (`init.sh`). **[H]** Si le moteur reste arrêté au-delà, les événements les plus anciens sont supprimés **sans avoir été analysés** (ils restent recherchables dans OpenSearch, mais n'ont jamais été détectés). Aucune métrique de perte n'est exposée.
- **Piste :** alerte sur le taux de remplissage du stream et le lag du consommateur ; compteur de messages écartés. P0-7.

#### REL-07 — Traitement séquentiel et ACK un par un · Faible · [V] + [H]

- Un seul consommateur traite les lots séquentiellement ; les ACK sont envoyés un à un et attendus. **[H]** Suffisant pour un lab ; limite de débit inconnue faute de benchmark. Ne pas optimiser avant d'avoir mesuré (voir §8).

#### REL-08 — Pas de haute disponibilité · Faible pour un lab · [V] (documentée)

- Un nœud OpenSearch, un serveur NATS. Acceptable pour le lab ; à documenter comme non-objectif ou comme profil « production » optionnel.

### 5.3 Fonctionnalités SOC

| ID | Constat | Statut | Gravité |
|---|---|---|---|
| FUN-01 | **Pas de cycle de vie des alertes** : la structure `Alert` (`siem-core/src/alert.rs`) n'a ni statut, ni assignation, ni verdict (vrai/faux positif), ni commentaires | [V] | Élevée |
| FUN-02 | **Pas de gestion d'incident** : aucun regroupement d'alertes en cas, pas de timeline, pas de preuves, pas de rapport | [V] | Élevée |
| FUN-03 | **Pas d'API de lecture propre** : la recherche passe uniquement par OpenSearch Dashboards ; aucune spécification OpenAPI | [V] | Moyenne |
| FUN-04 | **Risque par alerte seulement** : pas de risque cumulé par entité dans le temps (le dashboard additionne, mais rien ne déclenche) → pas de vrai *Risk-Based Alerting* | [V] | Moyenne |
| FUN-05 | **Couverture de détection réduite** : 15 règles, pas de rapport de couverture ATT&CK ; pas de procédure d'import contrôlé de SigmaHQ | [V] | Moyenne |
| FUN-06 | **Inventaire d'actifs minimal** : une liste d'actifs critiques dans `rules/attack/risk.yml` | [V] | Moyenne |
| FUN-07 | **Threat intel limitée aux IP** : pas de domaines, URL, hachés ; IOC locaux sans **date d'expiration** ; pas de STIX/TAXII | [V] | Moyenne |
| FUN-08 | **Validation d'entrée faible côté moteur** : `EcsEvent::from_value(..).unwrap_or_default()` — un événement malformé devient un événement vide au lieu d'aller dans une file d'erreurs | [V] | Moyenne |
| FUN-09 | **Aucune IA** : ni détection d'anomalies, ni UEBA, ni assistant | [V] | — (P2) |
| FUN-10 | **Pas de multi-tenant** | [V] | Non pertinent pour un lab (YAGNI) |

**Statuts (2026-12-19)** : FUN-01 traité au lot 6a (statut, verdict, assignation dans `siem-api` ; les commentaires viennent avec les incidents, lot 7) ; FUN-03 traité au lot 6a (API REST, recherche bornée, contrat OpenAPI) ; FUN-08 traité au lot 5 (validation stricte, stream DLQ).

### 5.4 Qualité, tests, documentation

| ID | Constat | Statut |
|---|---|---|
| QA-01 | **90 tests Rust passent**, clippy et rustfmt propres (voir §6) | [V] |
| QA-02 | `siem-engine` (binaire principal) n'a qu'**un** test unitaire ; la boucle `process_batch` / `deliver` (ACK, NAK, doublons) n'est testée que par les scripts PowerShell qui exigent la stack Docker | [V] |
| QA-03 | Les tests de bout en bout (`scripts/check_phase*.ps1`) sont **spécifiques à Windows PowerShell** et non automatisés | [V] |
| QA-04 | Pas de test de charge, pas de jeu de données de référence pour mesurer précision et rappel | [V] |
| QA-05 | `docs/` vide ; README monolithique ; pas de `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, ADR, ni modèle de menace écrit | [V] |
| QA-06 | Code et documentation cohérents en français ; conventions claires (un fichier VRL + tests par source, une règle + 2 cas de test) | [V] |
| QA-07 | **Écart entre le README et le code** : le README annonce des profils Compose `zeek` et `misp` (schéma, budget mémoire, arborescence « Zeek »), mais `docker-compose.yml` ne contient aucun service Zeek ni MISP. MISP n'existe que comme fournisseur de TI externe (URL + clé) | [V] |

### 5.5 Dette technique et duplications

| ID | Constat | Statut |
|---|---|---|
| DEBT-01 | `same()` (comparaison de jeton) dupliquée dans `siem-soar/src/api.rs` et `lab-agent/src/main.rs` | [V] |
| DEBT-02 | Décodeur Base64 écrit à la main dans `api.rs` (risque d'erreur ; la crate `base64` est déjà dans l'arbre de dépendances, via `async-nats` et d'autres — **[V, `cargo deny`, lot 0]**) | [V] |
| DEBT-03 | Initialisation d'OpenSearch et de NATS en script shell (`init.sh`) avec `curl` + `jq` : lisible, mais sans tests | [V] |
| DEBT-04 | Les 8 scripts `check_phaseN.ps1` reflètent l'historique des phases plutôt que des fonctions ; à regrouper en une suite de tests d'intégration | [V] |
| DEBT-05 | Version ECS figée en dur (`8.17.0`) dans chaque fichier VRL | [V] |
| DEBT-06 | `chrono` déclaré non maintenu (RUSTSEC-2026-0543) ; utilisé partout (horodatages, fenêtres). Exception datée dans `engine/deny.toml`, migration vers `jiff` à planifier | [V, lot 0] |

**Pas de dépendance inutile détectée** dans les `Cargo.toml` : chaque dépendance est utilisée par la crate qui la déclare **[V, lecture des manifestes ; pas de `cargo udeps`]**.

---

## 6. Contrôles exécutés

| Commande (depuis `engine/`) | Résultat |
|---|---|
| `cargo test --workspace` | **90 tests, 0 échec** (lab-agent 9 · siem-attack 7+2 · siem-core 8 · siem-correlate 9+3 · siem-engine 1 · siem-intel 4+6 · siem-notify 13 · siem-sigma 5+2+1 · siem-soar 14 · siemctl 6) |
| `cargo clippy --all-targets -- -D warnings` | Aucun avertissement |
| `cargo fmt --all -- --check` | Conforme |

Non exécutés : `scripts/test_vector.ps1` (exige Docker), `scripts/check_phase*.ps1` (exigent la stack complète).

---

## 7. Modèle de menace résumé

Version courte ; la version complète (STRIDE par composant) sera rédigée dans `docs/THREAT_MODEL.md` en phase 2.

| Acteur | Capacité supposée | Protections existantes | Manques |
|---|---|---|---|
| Attaquant dans `siem-lab` | Contrôle `attacker`, voire `victim-linux` | Réseau `internal`, agent filtré par IP + jeton, cibles protégées, Vector authentifié | Canaux en clair (SEC-02) |
| Logs forgés | Contenu arbitraire dans les champs | Échappement Discord/HTML, `textContent`, validation des cibles SOAR, commandes sans shell | Pas de borne de taille ni de schéma côté moteur (FUN-08) ; **l'IA future devra traiter les logs comme des données non fiables** |
| Service compromis (Vector, moteur) | Ses identifiants | Comptes OpenSearch dédiés | Droits JetStream admin (SEC-03) |
| Analyste malveillant ou jeton volé | Jeton SOAR | Plafond `SOAR_MAX_MODE`, journal | Pas d'imputabilité ni de rôles (SEC-01, SEC-06) |
| Perte de données | Panne disque, erreur humaine | Buffers disque Vector, rétention ISM | Pas de sauvegarde (REL-01) |

---

## 8. Mesures : ce qui existe et ce qui manque

Le moteur expose déjà des métriques utiles **[V]** : `siem_events_received_total`, `siem_event_lag_seconds`, `siem_detection_duration_seconds`, `siem_alerts_total`, erreurs de sortie, taille de l'état de corrélation. **Aucun chiffre de débit n'a été mesuré dans cet audit.**

Manquent : un générateur de charge reproductible, un jeu de données étiqueté (pour précision et rappel), le calcul du MTTD (horodatage événement → alerte) et du MTTR (alerte → clôture, impossible sans FUN-01). Le protocole sera écrit dans `docs/BENCHMARKS.md` en phase 2.

---

## 9. Ce que cet audit recommande de ne **pas** faire

- **Ne pas réécrire** le moteur ni changer de langage : il est testé, sûr et cohérent.
- **Ne pas remplacer ECS par OCSF** : le choix est justifié (`LEARNING.md`), tout l'outillage Sigma est en ECS. Un export OCSF peut venir plus tard, en sortie.
- **Ne pas ajouter Kafka, ClickHouse, Kubernetes ou des microservices** sans besoin mesuré : NATS JetStream et OpenSearch couvrent le volume d'un lab. Kubernetes n'est justifié que comme démonstration optionnelle (manifestes ou Helm), pas comme cible principale.
- **Ne pas confier la détection à l'IA** : elle doit trier, résumer et expliquer des alertes produites par le moteur déterministe.
- **Ne pas construire une interface web complète** avant d'avoir le modèle de données des incidents et une API : OpenSearch Dashboards reste l'outil d'exploration.

---

## 10. Suite proposée

La phase 2 (planification) produira `docs/ROADMAP.md`, `docs/ARCHITECTURE.md` (architecture cible et diagrammes Mermaid demandés), `docs/THREAT_MODEL.md`, `docs/BENCHMARKS.md` et les premiers ADR, à partir de la matrice priorisée de [FEATURE_MATRIX.md](FEATURE_MATRIX.md). Aucune modification structurante ne sera faite avant ta validation.
