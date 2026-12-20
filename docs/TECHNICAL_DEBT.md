# Dette technique

Suivi des constats DEBT-* de l'audit ([AUDIT.md §5.5](AUDIT.md#55-dette-technique-et-duplications)) et de la dette apparue depuis. Mise à jour à chaque lot.

| ID | Constat | État | Lot | Notes |
|---|---|---|---|---|
| DEBT-01 | Comparaison de jeton dupliquée (`siem-soar`, `lab-agent`), qui révélait la longueur du secret | **Résolu** | 1 | Crate `siem-auth` : `secret_eq` (empreintes SHA-256 comparées en temps constant avec `subtle`) |
| DEBT-02 | Décodeur Base64 écrit à la main dans l'API SOAR | **Résolu** | 1 | `siem_auth::basic_credentials`, crate `base64` (déjà dans l'arbre de dépendances) |
| DEBT-03 | Initialisation d'OpenSearch et de NATS en shell (`init.sh`), sans tests | Ouvert | — | À couvrir par la suite d'intégration (DEBT-04) |
| DEBT-04 | Huit scripts `check_phaseN.ps1` organisés par phase historique, Windows seulement, hors CI | Ouvert | 9 | Regrouper en une suite d'intégration exécutable sous Linux |
| DEBT-05 | Version ECS (`8.17.0`) écrite en dur dans chaque fichier VRL | **Résolu** | 5 | Posée une seule fois par la transformation `event_finalize` |
| DEBT-06 | `chrono` déclaré non maintenu (RUSTSEC-2026-0543) | Ouvert, exception datée | — | Exception dans `engine/deny.toml`, réexamen le 2027-03-01 ; migration vers `jiff` |
| DEBT-07 | `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620), via `async-nats` → `nkeys` | Ouvert, exception datée | — | Ne touche que les compilations nightly ; à retirer dès qu'`async-nats` tire une version corrigée |
| DEBT-08 | Le débit de l'entrée de rejeu (`throttle`) n'est pas couvert par un test Vector | **Résolu** | 2 | Les événements écartés déclenchent l'alerte `SiemRejeuEcarte`, testée par promtool |
| DEBT-09 | L'échec d'un snapshot planifié (politique `siem-daily`) n'est pas alerté : l'état Snapshot Management n'est pas exposé à Prometheus | Ouvert | — | Contrôle manuel : `./scripts/backup.ps1 -List` ; piste : métrique de l'âge du dernier snapshot réussi |
| DEBT-10 | Les alertes d'exploitation passent par Prometheus : s'il est arrêté, plus aucune n'est évaluée, et `siem-notify` ne fait que journaliser l'erreur de lecture | Ouvert, accepté (lab) | — | Compteur `siem_notify_platform_fetch_errors_total` ; une sonde externe serait nécessaire en production |
| DEBT-11 | Syslog du lab vers Vector en clair (TCP et UDP 5140, réseau `siem-lab`) : l'attaquant du lab peut lire ces logs et en injecter de faux | Ouvert, accepté (lab) | — | nginx n'émet son syslog qu'en UDP ; piste : syslog TCP+TLS pour `victim-linux` (rsyslog `gtls`), nginx via un fichier lu par un relais |
| DEBT-12 | API de validation du SOAR (:9102) en HTTP et joignable depuis le réseau du lab (vérifié : `/health` répondait 200 depuis `attacker`) | **Résolu** | 6b | API interne en HTTPS à TLS mutuel, seule l'identité `siem-api` est admise ; port non publié. Vérifié : depuis `attacker`, connexion refusée en HTTPS, aucune réponse en HTTP (`check_phase6.ps1`) |
| DEBT-13 | Certificats lus au démarrage seulement ; pas de liste de révocation | Ouvert, accepté (lab) | — | `certs-init` renouvelle à J-30 ; redémarrer la pile après renouvellement (DEPLOYMENT.md §2). Révoquer = recréer la CA (volume `certs`) |
| DEBT-14 | CLI `nats` recompilée depuis ses sources pour corriger ses dépendances Go (Dependabot ne suit pas ses versions) | Ouvert | — | Revenir au binaire officiel dès qu'une release postérieure à 0.5.2 embarque Go ≥ 1.27.5 et `x/net` ≥ 0.64.0 |
| DEBT-15 | Journal d'audit dans OpenSearch : écrasement complet possible pour `siem-soar` (pas de droit « création seule ») ; ancre de la tête de chaîne seulement dans le journal du conteneur | **Résolu** pour l'écriture (lot 6b) ; reste l'ancre | 6b | Journal unique en base (déclencheurs d'ajout seul) ; le SOAR transmet ses faits à `siem-api` (acteur imposé) et n'a plus aucun droit sur `siem-audit`, désormais figé. Reste : exporter la tête de chaîne hors de la base (piste : la publier dans la sauvegarde quotidienne) |
| DEBT-16 | Sessions en mémoire (siem-api depuis le lot 6b) : perdues au redémarrage, pas partagées entre plusieurs instances | Ouvert, accepté (lab) | — | Se reconnecter ; piste : table `sessions` (empreinte du jeton, expiration) dans PostgreSQL |
| DEBT-17 | Pas d'outil pour rejouer un événement de la DLQ après correction (la DLQ se lit avec `nats stream view DLQ`) | Ouvert | — | Commande `siemctl dlq` (lister, rejouer vers `events.*`) quand un besoin réel apparaît |
| DEBT-18 | Connexion de siem-api à PostgreSQL sans TLS (réseau interne `siem-control`, joignable par siem-api seulement) | Ouvert, accepté (lab) | — | TLS PostgreSQL avec la CA du lab (`ssl = on`, certificat serveur par certs-init) |
| DEBT-19 | `siem-api` a le droit d'écriture « index » sur `siem-alerts-*` (exigé par `_update` pour recopier le statut) : il pourrait modifier une alerte | Ouvert, accepté | — | Index de statut séparé si les dashboards peuvent s'en passer ; les alertes restent aussi 7 jours dans NATS |
| DEBT-20 | Deux interfaces web (SOAR :9102, siem-api :9104) avec des sessions séparées | **Résolu** | 6b | Page :9102 retirée ; décisions dans siem-api (même page que le triage) et `siemctl soar` vers :9104 |
| DEBT-21 | Preuves d'incident stockées dans PostgreSQL (1 Mio par fichier) | Ouvert, accepté (lab) | — | Stockage objet (volume dédié ou S3 compatible) avec l'empreinte en base, si des preuves volumineuses deviennent nécessaires |
