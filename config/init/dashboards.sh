#!/bin/sh
# Import des dashboards versionnés (dashboards/saved-objects/*.ndjson) dans
# OpenSearch Dashboards. Idempotent : overwrite=true remplace les objets existants.
#   docker compose run --rm dashboards-init
set -eu

OSD="http://opensearch-dashboards:5601"
AUTH="admin:${OPENSEARCH_ADMIN_PASSWORD}"
log() { echo "[dashboards-init] $*"; }

for i in $(seq 1 60); do
  if curl -s -u "$AUTH" "$OSD/api/status" | jq -e '.status.overall.state == "green"' >/dev/null 2>&1; then break; fi
  [ "$i" -eq 60 ] && { log "OpenSearch Dashboards injoignable"; exit 1; }
  sleep 5
done
log "OpenSearch Dashboards prêt"

for f in /saved-objects/*.ndjson; do
  res="$(curl -s -u "$AUTH" -H 'osd-xsrf: true' -X POST "$OSD/api/saved_objects/_import?overwrite=true" --form "file=@$f")"
  if ! echo "$res" | jq -e '.success == true' >/dev/null; then
    log "ERREUR à l'import de $(basename "$f") : $res"
    exit 1
  fi
  log "$(basename "$f") : $(echo "$res" | jq '.successCount') objet(s) importé(s)"
done

# Index pattern par défaut : les alertes
curl -s -u "$AUTH" -H 'osd-xsrf: true' -H 'Content-Type: application/json' \
  -X POST "$OSD/api/opensearch-dashboards/settings" -d '{"changes":{"defaultIndex":"siem-alerts"}}' >/dev/null
log "terminé : http://localhost:5601/app/dashboards#/view/siem-overview"
