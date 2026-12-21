#!/bin/sh
# Sauvegarde logique de PostgreSQL (lot 6b) : pg_dump au format « custom »
# (compressé, restaurable table par table avec pg_restore) dans le volume
# pg-backups. Compte : siem_migrate, propriétaire du schéma (lecture de tout).
#
#   pg-backup.sh         boucle : une sauvegarde au démarrage puis toutes les
#                        PG_BACKUP_INTERVAL_SECS secondes, rétention en jours
#   pg-backup.sh once    une seule sauvegarde ; affiche le nom du fichier
#
# Les erreurs sont vérifiées EXPLICITEMENT dans dump() : `set -e` est ignoré
# par sh dans une fonction appelée depuis un `if` ou un `$( )`, si bien qu'un
# pg_dump en échec produisait un fichier vide annoncé comme une réussite.
set -eu
PGPASSWORD="$(cat "${PG_PASSWORD_FILE:-/run/secrets/pg_migrate_password}")"
export PGPASSWORD
DIR=/backups
INTERVAL="${PG_BACKUP_INTERVAL_SECS:-86400}"
RETENTION="${PG_BACKUP_RETENTION_DAYS:-14}"

dump() {
  f="$DIR/siem-$(date -u +%Y%m%dT%H%M%SZ).dump"
  # écrit sous un nom temporaire : un fichier .dump est toujours complet
  if ! pg_dump -h "${PG_HOST:-postgres}" -U "${PG_USER:-siem_migrate}" -d "${PG_DATABASE:-siem}" \
    --format=custom --file="$f.partial"; then
    rm -f "$f.partial"
    return 1
  fi
  # un dump « custom » commence par la signature PGDMP et se relit en entier
  if [ "$(head -c 5 "$f.partial")" != "PGDMP" ] || ! pg_restore --list "$f.partial" >/dev/null; then
    echo "[pg-backup] fichier produit illisible" >&2
    rm -f "$f.partial"
    return 1
  fi
  mv "$f.partial" "$f" || return 1
  echo "$f"
}

if [ "${1:-}" = "once" ]; then
  dump || exit 1
  exit 0
fi

while true; do
  if f=$(dump); then
    echo "[pg-backup] sauvegarde $f ($(wc -c < "$f") octets)"
    # rétention seulement après une réussite : une panne longue ne doit pas
    # supprimer la dernière sauvegarde valide
    find "$DIR" -name 'siem-*.dump' -mtime +"$RETENTION" -print -delete | sed 's/^/[pg-backup] supprimée (rétention) : /'
  else
    echo "[pg-backup] ÉCHEC de la sauvegarde (rien n'est supprimé)" >&2
    rm -f "$DIR"/*.partial
  fi
  sleep "$INTERVAL"
done
