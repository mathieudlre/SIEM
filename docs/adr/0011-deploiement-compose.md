# ADR-0011 — Docker Compose comme cible ; Kubernetes en démonstration

- **Statut :** Accepté le 2026-12-14 (validation du plan de phase 2)
- **Date :** 2026-12-14

## Contexte
Le lab tourne sur un poste Windows (Docker Desktop, WSL2, budget ≈ 6 Go). La consigne demande une plateforme « cloud-ready » sans technologie ajoutée pour enrichir la stack.

## Décision
- **Docker Compose reste la cible de référence**, avec des **profils** : socle (par défaut), `lab` (victimes, attaquant), `ai` (siem-ai, Ollama), `observability` (Grafana, optionnel).
- **Cloud-ready** = images non root et sans état, configuration par variables et secrets en fichiers, sondes de santé, métriques, journaux JSON, sauvegardes documentées. C'est déjà largement le cas.
- **Kubernetes** : manifestes ou chart Helm **de démonstration** (lot 13), pour le socle seulement, **après** la stabilisation des lots précédents. Pas d'opérateur, pas de HA réelle promise.
- **IaC** : OpenTofu (licence MPL) si un déploiement cloud est réellement visé ; pas Terraform (BSL).
- **Environnements** : `dev` (poste), `ci` (éphémère), `demo` ; une variable `SIEM_ENV` et des fichiers `.env` séparés, jamais versionnés.

## Alternatives
Kubernetes comme cible principale : complexité d'exploitation disproportionnée pour un lab mono-poste.

## Validation
`docker compose --profile ... config` valide en CI ; démarrage à froid documenté et chronométré (mesure réelle, dans BENCHMARKS.md).
