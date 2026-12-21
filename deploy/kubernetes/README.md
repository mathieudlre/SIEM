# Démonstration Kubernetes (lot 13a)

Docker Compose reste la **cible de référence** du lab (ADR-0011). Ce dossier montre comment la couche applicative du SIEM se déploie sur Kubernetes, avec les mêmes garanties de sécurité :

| Élément | Choix |
|---|---|
| Périmètre | `siem-engine` (détection) et `siem-api` (triage, incidents, SOAR, assistant) |
| Données | NATS, OpenSearch et PostgreSQL **externes** (services managés, ou lancés à part dans l'espace de noms `siem-data`), joints par TLS |
| Espace de noms | `siem`, Pod Security Admission **restricted** imposée |
| Pods | utilisateur 10001, système de fichiers en lecture seule, aucune capacité, pas d'élévation de privilèges, seccomp `RuntimeDefault`, pas de jeton de compte de service |
| Réseau | NetworkPolicies : tout refusé par défaut, puis DNS, NATS, OpenSearch, PostgreSQL et SOAR flux par flux ; métriques ouvertes au seul espace `monitoring` |
| Secrets | jamais dans le dépôt : créés à part (ci-dessous) ; le mot de passe du propriétaire du schéma n'est monté que dans le conteneur d'init de migration |
| Règles | une ConfigMap par dossier de `rules/`, reconstituées dans `/etc/siem/rules` par un volume projeté (`sync-rules.sh`) |
| Réplicas | **une** de chaque : l'état de corrélation est un instantané unique (lot 8) et les sessions de l'API sont en mémoire (DEBT-16) |

## Rendu

```bash
bash deploy/kubernetes/sync-rules.sh        # après tout ajout ou retrait de règle
kubectl kustomize --load-restrictor LoadRestrictionsNone deploy/kubernetes > siem.yaml
```

`LoadRestrictionsNone` est nécessaire parce que les règles et la configuration des incidents restent à leur place dans le dépôt (pas de copie).

## Secrets à créer

Les clés reprennent les noms des secrets Compose (`/run/secrets/<clé>`) ; les certificats viennent de la CA du lab (`certs-init`) ou de votre PKI.

```bash
kubectl -n siem create secret generic siem-engine-secrets \
  --from-file=nats_engine_password --from-file=opensearch_engine_password \
  --from-file=abuseipdb_api_key --from-file=otx_api_key --from-file=misp_api_key
kubectl -n siem create secret generic siem-engine-tls --from-file=ca.crt --from-file=client.crt --from-file=client.key
kubectl -n siem create secret generic siem-api-secrets \
  --from-file=pg_api_password --from-file=opensearch_api_password --from-file=nats_api_password --from-file=siem_users
kubectl -n siem create secret generic siem-api-migrate-secrets --from-file=pg_migrate_password
kubectl -n siem create secret generic siem-api-tls --from-file=ca.crt --from-file=client.crt --from-file=client.key \
  --from-file=server.crt --from-file=server.key
```

## Ce qui a été vérifié (2026-12-21)

- **CI** (job « kubernetes ») : règles synchronisées avec `rules/`, rendu Kustomize, schémas validés par kubeconform pour Kubernetes 1.38 (26 ressources).
- **Manuellement**, sur un k3s 1.37 jetable lancé dans un conteneur : les 26 ressources sont acceptées ; les deux pods sont **admis** sous la politique `restricted` (puis attendent leurs secrets) ; un pod privilégié est refusé dans le même espace de noms.
- **Non vérifié** : le fonctionnement de bout en bout sur Kubernetes (images non publiées dans un registre, services de données absents du cluster de test). Les NetworkPolicies supposent un CNI qui les applique (Calico, Cilium…).
