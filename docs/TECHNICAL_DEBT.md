# Dette technique

Suivi des constats DEBT-* de l'audit ([AUDIT.md §5.5](AUDIT.md#55-dette-technique-et-duplications)) et de la dette apparue depuis. Mise à jour à chaque lot.

| ID | Constat | État | Lot | Notes |
|---|---|---|---|---|
| DEBT-01 | Comparaison de jeton dupliquée (`siem-soar`, `lab-agent`), qui révélait la longueur du secret | **Résolu** | 1 | Crate `siem-auth` : `secret_eq` (empreintes SHA-256 comparées en temps constant avec `subtle`) |
| DEBT-02 | Décodeur Base64 écrit à la main dans l'API SOAR | **Résolu** | 1 | `siem_auth::basic_credentials`, crate `base64` (déjà dans l'arbre de dépendances) |
| DEBT-03 | Initialisation d'OpenSearch et de NATS en shell (`init.sh`), sans tests | Ouvert | — | À couvrir par la suite d'intégration (DEBT-04) |
| DEBT-04 | Huit scripts `check_phaseN.ps1` organisés par phase historique, Windows seulement, hors CI | Ouvert | 9 | Regrouper en une suite d'intégration exécutable sous Linux |
| DEBT-05 | Version ECS (`8.17.0`) écrite en dur dans chaque fichier VRL | Ouvert | 5 | Centraliser |
| DEBT-06 | `chrono` déclaré non maintenu (RUSTSEC-2026-0543) | Ouvert, exception datée | — | Exception dans `engine/deny.toml`, réexamen le 2027-03-01 ; migration vers `jiff` |
| DEBT-07 | `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620), via `async-nats` → `nkeys` | Ouvert, exception datée | — | Ne touche que les compilations nightly ; à retirer dès qu'`async-nats` tire une version corrigée |
| DEBT-08 | Le débit de l'entrée de rejeu (`throttle`) n'est pas couvert par un test Vector | **Résolu** | 2 | Les événements écartés déclenchent l'alerte `SiemRejeuEcarte`, testée par promtool |
| DEBT-09 | L'échec d'un snapshot planifié (politique `siem-daily`) n'est pas alerté : l'état Snapshot Management n'est pas exposé à Prometheus | Ouvert | — | Contrôle manuel : `./scripts/backup.ps1 -List` ; piste : métrique de l'âge du dernier snapshot réussi |
| DEBT-10 | Les alertes d'exploitation passent par Prometheus : s'il est arrêté, plus aucune n'est évaluée, et `siem-notify` ne fait que journaliser l'erreur de lecture | Ouvert, accepté (lab) | — | Compteur `siem_notify_platform_fetch_errors_total` ; une sonde externe serait nécessaire en production |
