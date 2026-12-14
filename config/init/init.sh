#!/bin/sh
# Initialisation idempotente du SIEM : peut être relancé sans risque.
#   docker compose run --rm siem-init
set -eu

OS="https://opensearch:9200"
CURL="curl -sk -u admin:${OPENSEARCH_ADMIN_PASSWORD} -H Content-Type:application/json"
RETENTION="${EVENTS_RETENTION_DAYS:-14}"

log() { echo "[siem-init] $*"; }

# --- 1. Attendre OpenSearch ---------------------------------------------------
for i in $(seq 1 60); do
  if $CURL "$OS/_cluster/health" 2>/dev/null | grep -qE '"status":"(green|yellow)"'; then break; fi
  [ "$i" -eq 60 ] && { log "OpenSearch injoignable"; exit 1; }
  sleep 5
done
log "OpenSearch prêt"

# --- 2. Index templates (PUT = création ou remplacement) ----------------------
for f in /templates/*.json; do
  name="$(basename "$f" .json)"
  res="$($CURL -X PUT "$OS/_index_template/$name" --data-binary "@$f")"
  echo "$res" | grep -q '"acknowledged":true' || { log "template $name : ERREUR $res"; exit 1; }
  log "index template '$name' appliqué"
done

# --- 3. Politiques ISM (création, ou mise à jour avec contrôle de version) -----
for f in /ism/*.json; do
  name="$(basename "$f" .json)"
  body="$(sed "s/__EVENTS_RETENTION_DAYS__/$RETENTION/g" "$f")"
  current="$($CURL "$OS/_plugins/_ism/policies/$name")"
  if echo "$current" | jq -e '._seq_no' >/dev/null 2>&1; then
    seq="$(echo "$current" | jq '._seq_no')"; term="$(echo "$current" | jq '._primary_term')"
    url="$OS/_plugins/_ism/policies/$name?if_seq_no=$seq&if_primary_term=$term"
    verb="mise à jour"
  else
    url="$OS/_plugins/_ism/policies/$name"
    verb="création"
  fi
  res="$(echo "$body" | $CURL -X PUT "$url" --data-binary @-)"
  echo "$res" | jq -e '._id' >/dev/null || { log "ISM $name : ERREUR $res"; exit 1; }
  log "politique ISM '$name' ($verb, rétention ${RETENTION} j)"
done

# --- 4. Stream NATS JetStream des événements ----------------------------------
NATS="nats --server nats://nats:4222 --user engine --password ${NATS_ENGINE_PASSWORD}"
# Options modifiables après création
EDIT_OPTS="--subjects events.> --discard old \
  --max-age ${EVENTS_STREAM_MAX_AGE:-24h} --max-bytes ${EVENTS_STREAM_MAX_BYTES:-1GB}"
# Options figées à la création (stockage, rétention, réplicas)
CREATE_ONLY_OPTS="--storage file --retention limits --replicas 1"
if $NATS stream info EVENTS >/dev/null 2>&1; then
  # shellcheck disable=SC2086
  $NATS stream edit EVENTS $EDIT_OPTS --force >/dev/null
  log "stream NATS 'EVENTS' mis à jour"
else
  # shellcheck disable=SC2086
  $NATS stream add EVENTS $EDIT_OPTS $CREATE_ONLY_OPTS --defaults >/dev/null
  log "stream NATS 'EVENTS' créé"
fi

log "initialisation terminée"
