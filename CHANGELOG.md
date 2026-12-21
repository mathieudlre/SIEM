# Journal des modifications

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Les versions suivent la roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)) : un lot = une entrée.
Les phases 0 à 7 ont été reconstituées à partir de l'historique Git.

## [Non publié]

### Lot 15 — Vue « En direct »
#### Ajouté
- **Vue « En direct »** dans l'interface SOC, première entrée de la navigation : point d'état, fenêtre de 5 min, 15 min ou 1 h, pause ; indicateurs (événements par minute, alertes par niveau, sources actives, incidents ouverts) ; histogramme événements et alertes en SVG ; flux des 30 dernières alertes (nouvelles mises en évidence, clic vers le détail) et des 30 derniers événements (capteur, résultat, compte, hôte, flux réseau) ; sources classées par alertes puis par événements, avec le risque maximal ; bandeau quand un incident s'ouvre. Actualisation toutes les 5 s, seulement quand la vue est affichée et l'onglet visible.
- `GET /api/live?minutes=1..60` (dès `viewer`) : instantané borné (deux recherches OpenSearch avec délai de 5 s, une requête PostgreSQL ; champs renvoyés choisis, message tronqué à 200 caractères ; 8 sources au plus). Pas d'inscription au journal d'audit par appel.
- `check_api.ps1` : contrôle de l'instantané (bornes, champs, 400 hors fenêtre, 401 sans jeton).

### Correctif — sauvegardes PostgreSQL vides annoncées comme réussies
- Quand PostgreSQL était injoignable (panne du 2026-12-20), `pg-backup.sh` écrivait un fichier `.dump` de **0 octet** et journalisait une réussite : `set -e` est ignoré par `sh` dans une fonction appelée depuis un `if`. Les erreurs de `pg_dump` sont désormais vérifiées explicitement, et chaque fichier est relu (signature `PGDMP`, `pg_restore --list`) avant d'être gardé.
- La rétention ne s'applique plus qu'après une sauvegarde réussie : une panne longue ne supprime plus la dernière sauvegarde valide.
- `check_backup.ps1` vérifie le contenu du volume (aucun fichier vide, dernière sauvegarde relisible) au lieu des logs, et provoque un échec de `pg_dump` pour vérifier qu'il est signalé sans fichier. Le même test tourne dans la CI (job `compose`), sans le lab.

### Correctif — PostgreSQL revient à la version 17
- La mise à jour automatique vers `postgres:19-alpine` (PR #34) empêchait PostgreSQL de démarrer, même sur une installation neuve : à partir de la 18, l'image attend un volume monté sur `/var/lib/postgresql`, et une base 17 existante exige une migration `pg_upgrade`. Retour à `postgres:17-alpine` (version de la CI) ; Dependabot ne propose plus de version majeure de PostgreSQL (DEBT-28).

### Lot 14 — Interface SOC
#### Modifié
- **Refonte visuelle** de l'interface de `siem-api` (aucune ressource externe, CSP inchangée : ni script ni style en ligne) : thème sombre de centre de supervision, clair si le système le demande ; navigation latérale par sections (Alertes, Incidents, Réponse, Recherche, Actifs et rapports) avec compteurs ; indicateurs clés (nouvelles alertes, critiques et hautes ouvertes, incidents actifs avec MTTA/MTTR, actions à approuver) ; pastilles de sévérité et de statut ; panneau de détail regroupant faits, actions de triage, assistant IA et document JSON ; lignes cliquables ; messages temporaires ; mise en page adaptée aux écrans étroits ; page de connexion assortie.
- **Nouvelles vues** : recherche directe (en plus de la recherche en langage naturel, avec exemples), inventaire des actifs, générateur de rapport SOC (période, sections, Markdown ou JSON).
#### Ajouté
- `GET /api/alerts/counts` (dès `viewer`) : totaux exacts pour les indicateurs (la liste est paginée ; l'ancien compteur plafonnait à 50).
#### Corrigé
- Documentation de la recherche directe : la syntaxe `simple_query_string` utilise `|` (OU) et `-` (NON), pas les mots ET/OU/NON, et ne filtre pas par champ.
#### Vérifié
- Navigateur, 2026-12-21 : connexion, cinq vues, détail d'alerte, incident, recherche directe (6 résultats pour « Nikto », dont la tentative d'injection affichée comme du texte), tri par priorité, thème clair, affichage mobile ; aucune erreur de CSP. Tests Rust de `siem-api` (45) ; `check_api.ps1` 8/8 et `check_assets.ps1` 7/7 après déploiement.

### Lot 13b — Inventaire des actifs et rapport SOC
#### Ajouté
- **Inventaire des actifs** versionné (`config/assets/assets.yml` : nom, criticité, responsable, noms d'hôte avec joker), relu au démarrage de `siem-api` (`ASSETS_FILE`) ; `GET /api/assets` (dès `viewer`). La priorité de tri est pondérée par la criticité de l'actif visé (× 0,8 à × 1,5), expliquée ; un hôte absent est signalé « non inventorié ». Test d'accord avec `critical_assets` de `rules/attack/risk.yml`.
- **Rapport SOC périodique** `GET /api/reports/soc` (dès `viewer`) : période (1 à 90 jours) et sections au choix (alertes, incidents, SOAR, IA, actifs), JSON ou Markdown en fichier joint ; agrégats PostgreSQL, texte neutralisé, génération journalisée (`report.generate`). Lien dans l'interface.
- Kubernetes : inventaire monté dans `siem-api` (ConfigMap).
- `scripts/check_assets.ps1` (lab) ; 8 tests Rust de plus.
#### Vérifié
- Lab, 2026-12-21 : 4 actifs chargés ; 156 alertes ouvertes de la file pondérée par leur actif et expliquées ; rapport JSON (633 alertes sur 7 jours) et Markdown joint ; 4 paramètres invalides refusés (400) ; générations journalisées, audit intact.
#### Limites
- Deux sources de criticité (moteur et tri) et double poids d'un actif critique ; rapprochement par nom d'hôte seulement (DEBT-31).

### Lot 13a — Cloud et DevSecOps
#### Ajouté
- **Grafana** (profil `observability`) : image officielle épinglée, source Prometheus en lecture seule, tableau de bord « SIEM — vue d'exploitation » versionné (11 panneaux, 17 requêtes) et non modifiable ; 127.0.0.1 seulement, sans accès anonyme ; mot de passe admin en secret (`GRAFANA_ADMIN_PASSWORD`). `scripts/check_observability.ps1`.
- **SBOM** CycloneDX publiées en artefacts de CI : une par image, et celles des dépendances Rust (`Cargo.lock`) et Python.
- **Kubernetes (démonstration)** : manifestes Kustomize de `siem-engine` et `siem-api` (`deploy/kubernetes/`) : Pod Security « restricted », non root, lecture seule, aucune capacité, NetworkPolicies en refus par défaut, secrets hors du dépôt, règles en ConfigMaps générées (`sync-rules.sh`). Job CI « kubernetes » (règles synchronisées, rendu, kubeconform).
- CI : validation des profils `ai` et `observability` et de la surcharge du fournisseur distant.
#### Vérifié
- Lab : Grafana sain, accès anonyme refusé (401), 17 requêtes valides dont 15 avec des données. Manifestes : 26 ressources valides (kubeconform, Kubernetes 1.38) ; sur un k3s 1.37 jetable, ressources acceptées, pods admis sous `restricted`, pod privilégié refusé.
#### Limites
- Kubernetes non déployé de bout en bout (images non publiées, données externes absentes du cluster de test) ; une réplique de chaque service.

### Lot 12b — Priorisation, recherche en langage naturel, fournisseur distant
#### Ajouté
- **Priorisation** (`GET /api/alerts/priority`, dès `viewer`) : alertes ouvertes classées par risque × (0,5 + précision passée de la règle), précision lissée sur les verdicts des 90 derniers jours ; chaque priorité est expliquée ; aucun statut ni niveau modifié. Option « priorité » dans l'interface.
- **Recherche en langage naturel** (`POST /api/search/assist`, dès `analyst`) : le modèle propose un plan (cible, 4 filtres sur une liste de champs autorisés, mots-clés, 1 à 168 h) ; `siem-ai` vérifie que les valeurs viennent de la question ; `siem-api` revalide le plan et lance lui-même une recherche bornée ; plan et résultats affichés ; demandes tracées (`ai_analysis`, `kind = search`) et journalisées (`ai.search`). Migration `20261221000001`.
- **Fournisseur distant optionnel**, désactivé par défaut : API compatible OpenAI, surcharge `docker-compose.ai-remote.yml` (réseau avec sortie réservé à `siem-ai`, clé en secret) ; documents et questions **pseudonymisés** avant l'envoi, valeurs rétablies après vérification.
- `scripts/check_search.ps1` (lab) ; 22 tests Python et 6 tests Rust de plus.
#### Vérifié
- Lab, 2026-12-21 : 50 alertes classées et expliquées ; une question sur une adresse réelle donne 8 résultats, tous de cette adresse ; une question hostile est refusée ; aucune valeur inventée ; latence du plan de 3 à 14 s.
#### Limites
- Pseudonymisation incomplète (noms propres en texte libre, DEBT-29) ; priorisation par règle seulement (DEBT-30) ; fournisseur distant testé uniquement avec un fournisseur simulé.

### Lot 12a — Assistant SOC
#### Ajouté
- **Résumé d'alerte et d'incident** par un modèle **local** (Ollama 0.40.25, `qwen3:4b`, Apache 2.0), profil Compose `ai`, réseau interne sans sortie ; `scripts/pull_model.ps1` installe le modèle (seule étape avec Internet).
- `siem-ai` : écoute HTTPS en TLS mutuel (client `siem-api` seul) ; instructions fixes et versionnées ; données des logs en JSON délimité, échappé et borné ; schéma de réponse borné ; **garde-fous** : citations obligatoires et existantes, ancrage des adresses IP et des empreintes dans les documents cités ; réponse vérifiée, rejetée ou en erreur.
- `siem-api` : `POST /api/alerts/{id}/assist`, `POST /api/incidents/{id}/assist` (dès `analyst`, quota par compte, 429), `GET /api/ai/analyses` ; contexte construit par des requêtes fixes en lecture seule ; table `ai_analysis` en ajout seul ; journal d'audit `ai.analysis`. **Aucun effet** : ni statut, ni verdict, ni action SOAR.
- Interface : bouton « Résumé par l'IA », réponse marquée « Généré par IA », faits cités, retraits affichés.
- Évaluation face à l'injection de prompt (`python -m siem_ai assist-eval`, 20 scénarios avec mots témoins) ; `scripts/check_assistant.ps1` (injection réelle dans un User-Agent) ; DEBT-26 et DEBT-27.

#### Mise à jour
- `init_env.ps1`, `docker compose build siem-init`, `pull_model.ps1`, puis `docker compose --profile ai up -d --build` (voir `docs/DEPLOYMENT.md`).

### Lot 11 — UEBA
#### Ajouté
- **Service `siem-ai`** (Python 3.12, profil Compose `ai`, ADR-0009) : chaque heure, agrégats d'authentification par compte lus dans OpenSearch (connexions réussies et échouées, adresses et hôtes distincts, rareté de l'heure), référence de 7 jours, PyOD ECOD (Isolation Forest en option), seuil au quantile de contamination, explication par dimension, modèles versionnés (10 conservés).
- Les anomalies sont publiées comme **événements** (`events.ueba`) ; la règle Sigma `ueba_behavior_anomaly` (avec ses cas de test) en fait des alertes `low` (T1078). L'IA ne crée ni alerte ni action.
- Moindre privilège : compte NATS `ai` (le seul sujet `events.ueba`), rôle OpenSearch `siem_ai` (lecture de `siem-events-*`), certificat client, réseau interne `siem-ai` sans sortie ; `scripts/check_ai.ps1` le vérifie depuis le conteneur.
- Évaluation synthétique reproductible (`python -m siem_ai evaluate --seed 42`) : ECOD précision 94,7 %, rappel 75,0 %, taux de faux positifs 0,2 % ; résultats dans `benchmarks/results/2026-12-20-ad7ce8d-ueba/`.
- CI : job `ai` (pytest, `pip-audit`), image `siem-ai` dans la matrice Trivy ; Dependabot pour `ai/`.
- `docs/AI_ENGINE.md` ; DEBT-24 et DEBT-25.

#### Corrigé
- `docs/BENCHMARKS.md` : titre du document recollé en fin de ligne d'un résultat (reste d'une substitution du lot 9).

#### Mise à jour
- `./scripts/init_env.ps1` (crée `OPENSEARCH_AI_PASSWORD` et `NATS_AI_PASSWORD`, exigés même sans le profil `ai`), puis `docker compose up -d` ; pour l'UEBA : `docker compose --profile ai up -d --build`.

### Lot 10 — Détections statistiques
#### Ajouté
- **Moteur statistique** (`siem-correlate::stats`) : règles `rules/statistical/*.yml` de type `new_term` (valeur jamais vue pour une entité, après apprentissage, avec oubli) et `spike` (tranche au-dessus de moyenne + k écarts types et d'un minimum) ; s'appuient sur une règle Sigma d'entrée, la réduisent au silence ; état en temps des événements, persisté dans NATS KV, rechargement à chaud ; alertes expliquées (`rule.ruleset: statistical`).
- 4 règles : adresse jamais vue pour un compte, exécutable jamais lancé sur un hôte, pic d'échecs par compte, pic d'échecs SSH par serveur ; règle de base `process_start_any`.
- Scénarios `tests/statistical/` (un positif et un négatif par règle, exigés par les tests) ; `siemctl bench evaluate` et `siemctl coverage` incluent les règles statistiques.

#### Corrigé
- DEBT-23 : « Échec d'authentification SSH » n'alerte plus à chaque échec (entrée du pic par serveur) : 0 alerte sur 5 000 événements bénins au lieu de 55, précision 100 % (même graine).
- RBA : `min_distinct_rules` ramené à 2 (les échecs isolés n'alertant plus, un bruteforce réussi donne deux règles).

### Lot 9 — Couverture ATT&CK, mesures, documentation
#### Ajouté
- **`siemctl coverage`** : couverture MITRE ATT&CK des règles (tags, révocations suivies, statut), synthèse, JSON, `docs/COVERAGE.md` généré et couche ATT&CK Navigator (`docs/coverage/`).
- **Cycle de vie Sigma** : les règles `deprecated` et `unsupported` ne sont plus chargées (journalisé).
- **`siemctl bench evaluate`** : précision, rappel et faux positifs sur le jeu étiqueté (cas de détection, scénarios de corrélation) et un bruit de fond bénin synthétique ; reproductible (graine fixe) ; débit du détecteur seul.
- **`siemctl bench load`** et **`scripts/run_bench.ps1`** : charge réelle par paliers vers Vector (événements Windows synthétiques, rafales de bruteforce étiquetées), mesure de la perte, du débit du moteur, du retard, de la latence de détection, du rappel des rafales, du CPU et de la mémoire ; rapport dans `benchmarks/results/`.
- **Masquage des notifications** (`NOTIFY_MASK_FIELDS`) : pseudonymes stables pour les utilisateurs, hôtes et adresses, ligne de commande masquée ; OpenSearch inchangé.
- `docs/DETECTION_ENGINE.md` ; README allégé (détails déplacés dans `docs/DETECTION_ENGINE.md`, `docs/SOAR.md`, `docs/TESTING.md`).

#### Corrigé
- `@timestamp` des alertes : heure de détection de chaque événement, et non plus du début du lot (la latence mesurée pouvait être négative) ; le RBA compte en temps des événements (`event.created`).

### Lot 8 — Moteur à état persistant, RBA, cycle de vie des IOC
#### Ajouté
- **État de corrélation persistant** (ADR-0012) : instantané dans le bucket NATS KV `CORRELATION` après acquittement (30 s au plus) et à l'arrêt ; reprise au démarrage des groupes des règles inchangées (empreinte de définition) ; événements déjà comptés ignorés ; format versionné.
- **Point de reprise par lot** : un lot renvoyé en file (alertes non livrées) n'est plus compté deux fois.
- **Rechargement à chaud des règles** (empreinte des fichiers, 30 s) ; règle invalide refusée sans arrêter le moteur.
- **Budget de temps de la TI externe** (`INTEL_BUDGET_MS`, 2 s par lot) ; facteur de risque explicite quand la TI n'a pas été consultée.
- **Risque cumulé par entité (RBA)** : décroissance exponentielle, seuil, diversité des règles, silence ; alerte RBA expliquée (contributions).
- **IOC locaux** : types `domain` et `sha256`, `valid_until`, `added` + `decay_days` ; deux règles Sigma (domaine malveillant, empreinte malveillante) avec leurs cas de test.
- `docs/CORRELATION_ENGINE.md`, `docs/RISK_ENGINE.md`, `scripts/check_engine.ps1`.

#### Mise à jour
- `docker compose build`, `docker compose up -d`, puis `docker compose restart nats` (droits du compte `engine` sur son bucket KV) ; `siem-init` crée le bucket.

#### Limites
- Instantané limité à 1 Mio, groupes de `siem-notify` non persistés (DEBT-22).

### Lot 7 — Gestion des incidents
#### Ajouté
- **Incidents** dans PostgreSQL (migration `incidents`) : cycle de vie à 8 états (ARCHITECTURE.md §7), transitions contrôlées et versionnées, motif obligatoire pour clore, assignation, horodatages de prise en charge et de clôture.
- **Regroupement automatique** (`config/incidents/grouping.yml`) : même IP source ou même hôte dans une fenêtre ; `min_level` pour ouvrir, `include_min_level` pour les alertes de contexte, reprises à la création ; idempotent et sérialisé par clé.
- **Timeline, commentaires, tâches, preuves** (fichier de 1 Mio ou événement OpenSearch figé, SHA-256 calculé par siem-api) ; timeline et preuves en ajout seul (déclencheurs) ; téléchargement en pièce jointe uniquement.
- **Rapport Markdown** (`/api/incidents/{id}/report`) avec échappement des champs issus des journaux ; **MTTA et MTTR** (`/api/incidents/metrics`).
- Section « Incidents » dans l'interface ; bouton « Créer un incident » sur une alerte ; actions SOAR liées affichées.
- 14 opérations OpenAPI de plus (contrat vérifié) ; tests sur base (regroupement, contexte, cycle de vie, ajout seul, audit, HTTP) ; `scripts/check_incidents.ps1` (bruteforce hydra réel).
- `docs/INCIDENT_MANAGEMENT.md`.

#### Mise à jour
- `docker compose build`, `docker compose up -d` : `siem-api-migrate` crée les tables ; `config/incidents` est monté dans `siem-api`.

#### Limites
- Preuves stockées en base (DEBT-21) ; actions SOAR reliées par leurs alertes seulement.

### Lot 6b — Décisions SOAR via siem-api, sauvegarde PostgreSQL
#### Ajouté
- **Décisions de réponse dans siem-api** : routes `/api/actions` (lecture dès `viewer`, décision dès `responder`), section « Actions de réponse » dans la page de triage ; la demande est inscrite au journal en base **avant** l'appel au SOAR (503 sinon), puis le résultat. `siemctl soar` vise désormais siem-api (:9104, `SIEM_API_URL`).
- **API interne du SOAR** (:9102) en HTTPS à TLS mutuel : seule l'identité `siem-api` est admise ; plus de page web ni de comptes dans le SOAR ; port non publié. Sonde de santé sur le port des métriques.
- **Écoute interne de siem-api** (:9106, TLS mutuel, identité `siem-soar` exigée) : les faits de service du SOAR (proposition, exécution, expiration) sont chaînés dans le journal **en base** ; l'acteur `siem-soar` est imposé par siem-api.
- **Journal d'audit unique** : le compte OpenSearch du SOAR perd tout droit sur `siem-audit` (historique des lots 4 à 6a, figé, toujours vérifiable par `siemctl audit verify`).
- **Sauvegarde PostgreSQL** : service `pg-backup` (pg_dump quotidien, format custom, rétention 14 jours, volume `pg-backups`) ; `scripts/backup_postgres.ps1`, `scripts/restore_postgres.ps1` (restauration dans une autre base par défaut, `-Replace` explicite) ; `backup.ps1` sauvegarde les deux ; `check_backup.ps1` restaure dans une base de test et compare.
- **Resynchronisation du statut** dans OpenSearch : version recopiée suivie en base (`os_synced_version`), reprise des recopies en échec chaque minute, jauge `siem_api_workflow_unsynced` ; l'alerte `SiemRecopieStatutEnEchec` porte maintenant sur un retard de plus de 15 min.
- Module `siem_auth::serve` (serveur axum à TLS mutuel et client mTLS), partagé par `lab-agent`, `siem-soar` et `siem-api`.

#### Mise à jour
- `docker compose build`, puis `docker compose up -d` : `certs-init` émet les certificats serveur de `siem-soar` et `siem-api`, `storage-init` prépare `pg-backups`, `siem-init` retire les droits du SOAR sur `siem-audit`, `siem-api-migrate` applique la migration de suivi de recopie.
- Les favoris vers http://localhost:9102 sont à remplacer par http://localhost:9104.

#### Limites
- Tête de la chaîne d'audit non exportée hors de la base (DEBT-15) ; sessions en mémoire (DEBT-16) ; PostgreSQL sans TLS (DEBT-18).

### Lot 6a — Plan de contrôle (PostgreSQL, siem-api)
#### Ajouté
- **PostgreSQL** (service `postgres`, réseau interne `siem-control`, non exposé) : tables `alert_state` et `audit_log`, migrations versionnées appliquées par le conteneur one-shot `siem-api-migrate` (compte propriétaire) ; le service utilise un compte **sans droit DDL**.
- **siem-api** (http://localhost:9104) : alertes reçues depuis NATS (consommateur durable, reprise des 7 derniers jours), cycle de vie `new` → `acknowledged` → `in_progress` → `closed` avec verdict obligatoire, réouverture, assignation ; contrôle de version (deux modifications simultanées : une seule réussit, l'autre reçoit 409) ; statut recopié dans `siem.workflow.*` des alertes OpenSearch ; recherche bornée (7 jours, 100 résultats, syntaxe restreinte, 5 s) ; contrat OpenAPI vérifié par un test.
- **Journal d'audit en base** (ADR-0008, étape 2) : chaîné comme `siem-audit`, écrit dans la même transaction que le changement d'état, protégé par un déclencheur qui refuse `UPDATE`, `DELETE` et `TRUNCATE` ; `GET /api/audit/verify` (admin).
- **Interface de triage** sans script en ligne : CSP `script-src 'self'`, données affichées par `textContent`.
- Module `siem_auth::gate` (connexion, sessions, verrouillage, annuaire relu à chaud), désormais partagé par `siem-soar` et `siem-api`.
- Alerte d'exploitation `SiemRecopieStatutEnEchec` ; job CI « api-db » (tests sur un PostgreSQL de service) ; image `siem-api` scannée par Trivy.
- `docs/API.md`, `scripts/check_api.ps1`.

#### Corrigé (trouvé pendant la vérification)
- La recopie du statut dans OpenSearch exige les droits `indices:data/write/bulk` (niveau cluster) et `index` sur les alertes : accordés au seul compte `siem-api`, compromis documenté (DEBT-19).

#### Mise à jour
- `./scripts/init_env.ps1` (5 nouveaux secrets), `docker compose build`, `docker compose up -d`, puis `docker compose restart nats` (nouveau compte NATS `api`).

#### Limites
- Connexion à PostgreSQL sans TLS (DEBT-18) ; deux interfaces web jusqu'au lot 6b (DEBT-20) ; pas encore de `pg_dump` dans les sauvegardes (lot 6b).

### Lot 5 — Qualité d'ingestion
#### Ajouté
- **Brut conservé** : `event.original` sur toutes les sources (ligne reçue, lignes auditd jointes, JSON de rejeu sans les métadonnées de Vector), borné à 32 Kio (étiquette `original_truncated`), non indexé dans les nouveaux index.
- **Empreinte d'identité** `event.hash` (SHA-256 de module, hôte, horodatage et brut) : `_id` du document OpenSearch et `Nats-Msg-Id` du message NATS. Un événement réémis ne crée ni second document ni second événement analysé.
- Transformation commune `event_finalize` : `ecs.version` posée une seule fois (DEBT-05 résolu), `event.ingested`, borne, empreinte.
- **Validation stricte** dans le moteur (JSON, objet, profondeur ≤ 32, `` RFC 3339, `event.module`) ; un événement invalide part dans le nouveau stream NATS **`DLQ`** (`dlq.events`, 7 jours) avec sa raison, au lieu d'être jeté. Métrique `siem_events_invalid_total{reason}`, alerte `SiemEvenementsInvalides`.
- `docs/DATA_SCHEMA.md` ; `scripts/check_ingestion.ps1`.
- Tests : 6 tests Vector (brut par source, métadonnées exclues, empreinte, identifiant) et 4 tests Rust (raisons de rejet).

#### Corrigé (trouvé pendant la vérification)
- Le sink OpenSearch de Vector **retire** le champ désigné par `id_key` : l'empreinte est copiée dans un champ temporaire pour rester dans le document.
- L'entrée HTTP de Vector ajoute `source_type` et `timestamp` (heure d'arrivée) : retirés du brut, sinon deux envois identiques n'avaient pas la même empreinte.

#### Mise à jour
- `docker compose build` puis `up -d`, et **`docker compose restart nats vector`** (configurations montées depuis le dépôt).

### Lot 4 — Identité, rôles, journal d'audit chaîné
#### Sécurité
- **Comptes nominatifs** pour le SOAR : fichier `secrets/siem-users.yml` (hors git, secret Docker), mots de passe Argon2id, jetons d'API personnels (SHA-256). Le jeton partagé `SOAR_API_TOKEN` et la signature par nom libre disparaissent : la décision est signée par l'identité authentifiée.
- **Rôles** `viewer`, `analyst`, `responder`, `admin` ; lecture dès `viewer`, décision dès `responder` ; refus journalisés.
- **Quatre yeux** : `isolate_host` (et toute action `sensitive: true`) exige deux personnes distinctes et n'est jamais exécutée en `auto`.
- **Page de connexion** et cookie de session `HttpOnly`, `SameSite=Strict` (8 h) ; déconnexion ; identité réévaluée à chaque requête (révocation sous 10 s) ; 5 échecs en 15 min → verrouillage de 15 min par compte et par adresse ; en-têtes CSP, `X-Frame-Options`, `nosniff`, `no-store`.
- **Journal d'audit chaîné** (`siem-audit`, crate `siem-audit`) : connexions, refus, décisions humaines (demande journalisée avant d'agir, sinon 503) et décisions du service. `siemctl audit verify` recalcule la chaîne. Le SOAR ne peut ni supprimer ni `_update` le journal.
- **Comptes OpenSearch des analystes** : rôles `soc_analyst` et `soc_engineer`, script `scripts/add_os_user.ps1`.

#### Ajouté
- `siemctl user add | remove | list` (mot de passe saisi sans écho, jeton affiché une fois) ; `siemctl audit verify [--expect-head] [--index]`.
- `siem-auth` : fonctionnalité `users` (annuaire, rôles, sessions, limitation des essais).
- Alerte d'exploitation `SiemJournalAuditEnEchec` et son test promtool.
- `docs/SOAR.md`.
- Tests : 16 nouveaux tests Rust (rôles par route, CSRF, session, verrouillage, révocation, quatre yeux, chaînage) ; `check_phase6.ps1` avec des comptes nominatifs temporaires ; `check_phase7.ps1` : droits du journal, falsification d'une copie détectée, rôles analystes.

#### Modifié
- `siem-soar-actions` : champs `approvals` et `required_approvals` ; `siem-init` ajoute les nouveaux champs aux index uniques existants.
- `init_env.ps1` crée `secrets/siem-users.yml` vide.

#### Mise à jour
- Lancer `./scripts/init_env.ps1`, reconstruire la pile, puis créer au moins un compte `responder` avec `siemctl user add`. L'ancienne clé `SOAR_API_TOKEN` de `.env` n'est plus utilisée.

#### Limites
- Écrasement complet du journal possible pour le compte du SOAR (détecté, pas empêché) ; ancre seulement dans les journaux du conteneur (DEBT-15). Sessions en mémoire (DEBT-16).

### Correctif après le lot 3 — CI de `main`
#### Corrigé
- **Image d'initialisation** : la CLI `nats` 0.5.2 (dernière release) embarquait Go 1.27.4 et `golang.org/x/net` 0.63.0, visés par 7 CVE HIGH publiées depuis le lot 0 (job Trivy en échec). Elle est désormais **recompilée depuis ses sources** (archive vérifiée par SHA-256) avec Go 1.27.5 et `x/net` 0.64.0 : 0 vulnérabilité HIGH ou CRITICAL corrigeable.
- **gitleaks** : faux positif ajouté à `.gitleaksignore` (jeton volontairement faux envoyé par l'attaquant dans `check_phase6.ps1`).

### Lot 3 — TLS mutuel interne
#### Sécurité
- **NATS en TLS mutuel** : TLS 1.3, certificat client signé par la CA du lab **exigé** pour toute connexion (`verify: true`), en plus du mot de passe de chaque compte. Vector, moteur, notificateur, SOAR et `siem-init` présentent chacun leur certificat.
- **SOAR → `lab-agent` en HTTPS à certificat client obligatoire** : l'agent n'accepte que l'identité `siem-soar` (nom dans le `subjectAltName`), puis vérifie toujours le jeton et l'adresse source. Sans certificat, la connexion est rompue pendant la poignée de main ; un certificat du lab au nom d'un autre service est refusé. Le SOAR refuse une URL d'agent qui n'est pas en `https://` et ne reconnaît que la CA du lab.
- **Entrée de rejeu Vector en HTTPS** (mot de passe Basic conservé) : `siemctl replay` et `simulate_attacks.sh` vérifient le certificat de Vector.

#### Ajouté
- `certs-init` émet les certificats serveur (`nats`, `vector`, `lab-agent`) et client (`vector`, `siem-engine`, `siem-notify`, `siem-soar`) ; chaque service ne monte que son sous-dossier du volume `certs`.
- `siem-auth` : fonctionnalités `tls` (serveur rustls à certificat client obligatoire, contrôle d'identité) et `nats` (connexion TLS des services, installation du fournisseur cryptographique).
- `scripts/export_ca.ps1` : exporte le certificat public de la CA (`lab-ca.crt`) pour `siemctl` ; option `--ca-file` / `SIEM_CA_FILE`.
- Tests : poignée de main mTLS en mémoire (sans certificat, autre CA, autre identité), test HTTPS de bout en bout de `lab-agent`, URL d'agent en HTTP refusée, configuration TLS NATS ; étape « TLS mutuel exigé » dans `check_phase7.ps1` ; `check_phase6.ps1` vérifie que l'attaquant est refusé au niveau TLS.

#### Modifié
- `check_phase1.ps1` interroge NATS avec la CLI de `siem-init` (certificat client) au lieu de l'image `nats-box`.
- Mise à jour : toute la pile doit être mise à jour en une fois (NATS refuse les clients en clair) ; voir `docs/DEPLOYMENT.md`.

#### Limites
- Syslog du lab, API SOAR :9102 : toujours en clair (DEBT-11, DEBT-12). Certificats relus au redémarrage seulement (DEBT-13). Test d'usurpation ARP non réalisé.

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
