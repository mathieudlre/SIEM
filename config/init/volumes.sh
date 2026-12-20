#!/bin/sh
# Préparation des volumes (one-shot, lancé en root par le service storage-init).
# Docker crée un volume vide appartenant à root : chaque volume de sauvegarde est
# donné à l'utilisateur du service qui y écrit.
set -eu
# Dépôt de snapshots d'OpenSearch (uid 1000)
chown 1000:1000 /snapshots
chmod 0700 /snapshots
echo "[storage-init] /snapshots prêt (uid 1000, 0700)"
# Sauvegardes PostgreSQL (lot 6b) : utilisateur postgres de l'image alpine (uid 70)
chown 70:70 /pg-backups
chmod 0700 /pg-backups
echo "[storage-init] /pg-backups prêt (uid 70, 0700)"
