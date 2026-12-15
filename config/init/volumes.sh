#!/bin/sh
# Préparation des volumes (one-shot, lancé en root par le service storage-init).
# Le dépôt de snapshots d'OpenSearch doit appartenir à l'utilisateur d'OpenSearch
# (uid 1000) : Docker crée un volume vide appartenant à root.
set -eu
chown 1000:1000 /snapshots
chmod 0700 /snapshots
echo "[storage-init] /snapshots prêt (uid 1000, 0700)"
