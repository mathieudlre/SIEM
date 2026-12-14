# ADR-0003 — Sigma via rsigma, detection-as-code imposé par les tests

- **Statut :** Accepté (rétro)
- **Date :** 2026-12-14

## Contexte
Les règles doivent être portables, relisibles et testées. Trois crates Sigma ont été évaluées en phase 2 du projet (voir README).

## Décision
- Règles et corrélations au **format Sigma standard**.
- Évaluation par **rsigma** (MIT), version **épinglée** (`=0.31.0`), isolée derrière la crate `siem-sigma`.
- **Chaque règle** a au moins un cas `match_*` et un cas `nomatch_*` ; chaque corrélation un scénario positif et un négatif. `cargo test` échoue sinon.
- Le moteur **refuse de démarrer** sur une règle invalide, sans `id` ou dupliquée.

## Conséquences
- Mise à jour de rsigma = décision explicite, rejouée sur tous les cas de test.
- À ajouter : exploitation du champ `status` (règles `experimental` émises en niveau réduit ou non émises), rapport de couverture ATT&CK, import contrôlé de règles SigmaHQ (licence DRL 1.1, attribution conservée).
- Les détections statistiques (nouveau terme, pic) seront ajoutées **à côté** de Sigma, avec la même discipline de tests (ADR-0009).
