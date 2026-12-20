#!/bin/sh
# Initialisation idempotente du SIEM : peut être relancé sans risque.
#   docker compose run --rm siem-init
set -eu

OS="https://opensearch:9200"
# Authentification par le CERTIFICAT du super-administrateur (admin_dn), et
# vérification du certificat d'OpenSearch par la CA du lab : pas de -k.
CURL="curl -s --cacert /certs/ca.crt --cert /certs/admin.crt --key /certs/admin.key -H Content-Type:application/json"
RETENTION="${EVENTS_RETENTION_DAYS:-14}"

log() { echo "[siem-init] $*"; }

# --- 1. Attendre OpenSearch ---------------------------------------------------
for i in $(seq 1 60); do
  if $CURL "$OS/_cluster/health" 2>/dev/null | grep -qE '"status":"(green|yellow)"'; then break; fi
  [ "$i" -eq 60 ] && { log "OpenSearch injoignable"; exit 1; }
  sleep 5
done
log "OpenSearch prêt"

# --- 1 bis. Comptes : un par service, avec le minimum de droits ---------------
SEC="$OS/_plugins/_security/api"
put_sec() {   # put_sec <ressource> <json>
  res="$(printf '%s' "$2" | $CURL -X PUT "$SEC/$1" --data-binary @-)"
  echo "$res" | grep -qE '"status":"(OK|CREATED)"' || { log "sécurité $1 : ERREUR $res"; exit 1; }
}
user() {      # user <nom> <mot de passe> <description>
  [ -n "$2" ] || { log "mot de passe vide pour $1 (voir .env)"; exit 1; }
  put_sec "internalusers/$1" "$(jq -n --arg p "$2" --arg d "$3" '{password: $p, description: $d}')"
}
# Rôle d'écriture : lire l'état du cluster, écrire en _bulk dans SES index
writer_role() {   # writer_role <rôle> <motifs d'index JSON>
  put_sec "roles/$1" "$(jq -n --argjson idx "$2" '{
    cluster_permissions: ["cluster_monitor", "cluster_composite_ops"],
    index_permissions: [{index_patterns: $idx, allowed_actions: ["crud", "create_index", "indices:admin/mapping/put"]}]}')"
}

# admin : le compte HUMAIN (Dashboards, scripts de vérification). Son mot de passe
# est (re)fixé ici : indispensable après un premier démarrage sans config de démo.
put_sec internalusers/admin "$(jq -n --arg p "$OPENSEARCH_ADMIN_PASSWORD" \
  '{password: $p, backend_roles: ["admin"], description: "Administrateur humain du lab"}')"

writer_role siem_vector '["siem-events-*"]'
writer_role siem_engine '["siem-alerts-*", "siem-health-*"]'
# SOAR : état courant des actions (lecture, écriture), rien d'autre.
put_sec roles/siem_soar "$(jq -n '{
  cluster_permissions: ["cluster_monitor", "cluster_composite_ops"],
  index_permissions: [
    {index_patterns: ["siem-soar-actions"], allowed_actions: ["crud", "create_index", "indices:admin/mapping/put"]}]}')"
# Lot 6b : le journal d'audit fait foi dans PostgreSQL ; siem-soar n'écrit plus dans
# siem-audit (historique des lots 4 à 6a, désormais en lecture seule pour tous).
user siem-vector     "$OPENSEARCH_VECTOR_PASSWORD"     "Vector : écrit les événements"
user siem-engine     "$OPENSEARCH_ENGINE_PASSWORD"     "Moteur : écrit les alertes et la santé"
user siem-soar       "$OPENSEARCH_SOAR_PASSWORD"       "SOAR : journal des actions de réponse"
# siem-api (lot 6) : lit les alertes et les événements (recherche bornée) et recopie
# le statut de travail dans les alertes. _update exige aussi le droit « index » dans
# OpenSearch (le document est réécrit) : siem-api pourrait donc modifier une alerte,
# mais ni la supprimer ni écrire ailleurs. PostgreSQL reste la référence de l'état.
put_sec roles/siem_api "$(jq -n '{
  cluster_permissions: ["cluster_monitor", "indices:data/write/bulk"],
  index_permissions: [
    {index_patterns: ["siem-alerts-*", "siem-events-*"], allowed_actions: ["read"]},
    {index_patterns: ["siem-alerts-*"], allowed_actions: ["indices:data/write/update", "indices:data/write/index", "indices:data/write/bulk*"]}]}')"
user siem-api        "$OPENSEARCH_API_PASSWORD"        "siem-api : triage des alertes, recherche bornée"
put_sec rolesmapping/siem_api '{"users": ["siem-api"]}'
# siem-ai (lot 11, ADR-0009) : LECTURE SEULE des événements, pour ses agrégats
# horaires UEBA. Aucune écriture : ses signaux passent par NATS (events.ueba) et
# le moteur déterministe.
put_sec roles/siem_ai "$(jq -n '{
  cluster_permissions: ["cluster_monitor"],
  index_permissions: [{index_patterns: ["siem-events-*"], allowed_actions: ["read"]}]}')"
user siem-ai         "$OPENSEARCH_AI_PASSWORD"         "siem-ai : agrégats UEBA (lecture seule)"
put_sec rolesmapping/siem_ai '{"users": ["siem-ai"]}'
# Serveur Dashboards : OpenSearch accorde des droits spéciaux sur les index système
# (.kibana...) au compte NOMMÉ dans sa configuration (kibana.server_username,
# « kibanaserver »), non modifiable par l'API. On garde donc ce nom, mais son mot
# de passe de démo (public) est remplacé par un secret aléatoire.
user kibanaserver    "$OPENSEARCH_DASHBOARDS_PASSWORD" "Serveur OpenSearch Dashboards"
put_sec rolesmapping/siem_vector '{"users": ["siem-vector"]}'
put_sec rolesmapping/siem_engine '{"users": ["siem-engine"]}'
put_sec rolesmapping/siem_soar   '{"users": ["siem-soar"]}'
put_sec rolesmapping/kibana_server '{"users": ["kibanaserver"]}'
# Analystes humains (lot 4, ADR-0006) : comptes NOMINATIFS créés par
# scripts/add_os_user.ps1, avec le rôle soc_analyst ou soc_engineer (rôle « backend »).
# Lecture seule des données du SIEM ; soc_engineer lit aussi le journal d'audit.
soc_read='["siem-events-*", "siem-alerts-*", "siem-health-*", "siem-soar-actions"]'
put_sec roles/soc_analyst "$(jq -n --argjson idx "$soc_read" '{
  cluster_permissions: ["cluster_composite_ops_ro"],
  index_permissions: [{index_patterns: $idx, allowed_actions: ["read"]}]}')"
put_sec roles/soc_engineer "$(jq -n --argjson idx "$soc_read" '{
  cluster_permissions: ["cluster_composite_ops_ro", "cluster_monitor"],
  index_permissions: [{index_patterns: ($idx + ["siem-audit"]), allowed_actions: ["read", "indices_monitor"]}]}')"
put_sec rolesmapping/soc_analyst  '{"backend_roles": ["soc_analyst"]}'
put_sec rolesmapping/soc_engineer '{"backend_roles": ["soc_engineer"]}'
# Accès à l'interface Dashboards (recherches et tableaux enregistrés)
put_sec rolesmapping/kibana_user  '{"backend_roles": ["kibanauser", "soc_analyst", "soc_engineer"]}'
log "comptes de service : siem-vector, siem-engine, siem-soar ; kibanaserver (Dashboards) avec un mot de passe secret"

# Autres comptes de la configuration de démo : mots de passe PUBLICS, jamais utilisés ici
for u in kibanaro logstash readall snapshotrestore anomalyadmin; do
  code="$($CURL -o /dev/null -w '%{http_code}' -X DELETE "$SEC/internalusers/$u")"
  case "$code" in
    200) log "compte de démo '$u' supprimé" ;;
    404) ;;
    *) log "suppression de '$u' : HTTP $code"; exit 1 ;;
  esac
done
# --- 2. Index templates (PUT = création ou remplacement) ----------------------
for f in /templates/*.json; do
  name="$(basename "$f" .json)"
  res="$($CURL -X PUT "$OS/_index_template/$name" --data-binary "@$f")"
  echo "$res" | grep -q '"acknowledged":true' || { log "template $name : ERREUR $res"; exit 1; }
  log "index template '$name' appliqué"
done
# Journal d'audit (lot 4) : index unique créé ici (le SOAR n'a pas le droit de créer
# d'index), jamais supprimé par l'ISM.
code="$($CURL -o /dev/null -w '%{http_code}' "$OS/siem-audit")"
if [ "$code" = "404" ]; then
  res="$($CURL -X PUT "$OS/siem-audit")"
  echo "$res" | grep -q '"acknowledged":true' || { log "index siem-audit : ERREUR $res"; exit 1; }
  log "index siem-audit créé"
fi
# Index uniques déjà existants : le template ne s'applique qu'à la création d'un
# index ; on leur ajoute donc les champs nouveaux du template (ajout seulement,
# OpenSearch refuse tout changement de type). Exemple : approbations du lot 4.
for idx in siem-soar-actions siem-audit; do
  code="$($CURL -o /dev/null -w '%{http_code}' "$OS/$idx")"
  [ "$code" = "200" ] || continue
  res="$(jq '.template.mappings' "/templates/$idx.json" | $CURL -X PUT "$OS/$idx/_mapping" --data-binary @-)"
  echo "$res" | grep -q '"acknowledged":true' || { log "mapping de $idx : ERREUR $res"; exit 1; }
  log "mapping de l'index $idx à jour"
done
# Index d'événements déjà créés (un par jour) : champs event.* nouveaux (lot 5 :
# event.original non indexé, event.hash). Sans blocage : un conflit éventuel ne
# touche que les index du jour, les suivants prennent le template.
res="$(jq '{properties: {event: .template.mappings.properties.event}}' /templates/siem-events.json \
  | $CURL -X PUT "$OS/siem-events-*/_mapping?allow_no_indices=true" --data-binary @-)"
if echo "$res" | grep -q '"acknowledged":true'; then
  log "mapping event.* des index d'événements existants à jour"
else
  log "AVERTISSEMENT : mapping event.* des index existants non appliqué : $res"
fi
# Index d'alertes déjà créés : statut de travail recopié par siem-api (lot 6)
res="$(jq '{properties: {siem: {properties: {workflow: .template.mappings.properties.siem.properties.workflow}}}}' /templates/siem-alerts.json \
  | $CURL -X PUT "$OS/siem-alerts-*/_mapping?allow_no_indices=true" --data-binary @-)"
if echo "$res" | grep -q '"acknowledged":true'; then
  log "mapping siem.workflow des index d'alertes existants à jour"
else
  log "AVERTISSEMENT : mapping siem.workflow des index d'alertes non appliqué : $res"
fi

# --- 3. Politiques ISM (création, ou mise à jour avec contrôle de version) -----
for f in /ism/*.json; do
  name="$(basename "$f" .json)"
  body="$(sed -e "s/__EVENTS_RETENTION_DAYS__/$RETENTION/g" \
              -e "s/__ALERTS_RETENTION_DAYS__/${ALERTS_RETENTION_DAYS:-90}/g" "$f")"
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
  log "politique ISM '$name' ($verb)"
done

# --- 3 bis. Sauvegardes : dépôt de snapshots et politique planifiée (lot 2) ------
# Dépôt « fs » sur le volume snapshots (path.repo dans opensearch.yml). PUT idempotent.
REPO="siem-backups"
res="$($CURL -X PUT "$OS/_snapshot/$REPO" --data-binary \
  '{"type": "fs", "settings": {"location": "/usr/share/opensearch/snapshots", "compress": true}}')"
echo "$res" | grep -q '"acknowledged":true' || { log "dépôt de snapshots : ERREUR $res"; exit 1; }
log "dépôt de snapshots '$REPO' prêt"

# Politique Snapshot Management : un snapshot des index siem-* chaque nuit, purge
# des plus anciens. Création, ou mise à jour avec contrôle de version (comme l'ISM).
SM="siem-daily"
sm_body="$(jq -n \
  --arg cron "${SNAPSHOT_CRON:-0 3 * * *}" \
  --arg age "${SNAPSHOT_MAX_AGE:-14d}" \
  --argjson count "${SNAPSHOT_MAX_COUNT:-14}" \
  --arg repo "$REPO" '{
  description: "Sauvegarde quotidienne des index du SIEM (lot 2)",
  creation: {schedule: {cron: {expression: $cron, timezone: "UTC"}}, time_limit: "1h"},
  deletion: {schedule: {cron: {expression: $cron, timezone: "UTC"}},
             condition: {max_age: $age, max_count: $count, min_count: 1}, time_limit: "1h"},
  snapshot_config: {repository: $repo, indices: "siem-*", date_format: "yyyy.MM.dd-HH.mm",
                    timezone: "UTC", include_global_state: false, ignore_unavailable: true,
                    partial: false}
}')"
current="$($CURL "$OS/_plugins/_sm/policies/$SM")"
if echo "$current" | jq -e '._seq_no' >/dev/null 2>&1; then
  seq="$(echo "$current" | jq '._seq_no')"; term="$(echo "$current" | jq '._primary_term')"
  res="$(echo "$sm_body" | $CURL -X PUT "$OS/_plugins/_sm/policies/$SM?if_seq_no=$seq&if_primary_term=$term" --data-binary @-)"
  verb="mise à jour"
else
  res="$(echo "$sm_body" | $CURL -X POST "$OS/_plugins/_sm/policies/$SM" --data-binary @-)"
  verb="création"
fi
echo "$res" | jq -e '._id' >/dev/null || { log "politique de snapshots $SM : ERREUR $res"; exit 1; }
log "politique de snapshots '$SM' ($verb)"

# --- 4. Streams NATS JetStream ------------------------------------------------
# Compte « admin » (seul autorisé à administrer JetStream). Identifiants passés par
# l'environnement de la CLI (NATS_USER, NATS_PASSWORD), jamais en argument : un
# argument est visible dans la liste des processus.
# TLS mutuel (lot 3) : certificat client de siem-init (/certs, sous-dossier admin/)
export NATS_CA=/certs/ca.crt NATS_CERT=/certs/admin.crt NATS_KEY=/certs/admin.key
export NATS_URL="tls://nats:4222" NATS_USER="admin" NATS_PASSWORD="${NATS_ADMIN_PASSWORD:?NATS_ADMIN_PASSWORD manquant (voir .env)}"
NATS="nats"
# Options figées à la création (stockage, rétention, réplicas)
CREATE_ONLY_OPTS="--storage file --retention limits --replicas 1"

# ensure_stream <nom> <sujets> <max-age> <max-bytes>
ensure_stream() {
  # Options modifiables après création
  edit_opts="--subjects $2 --discard old --max-age $3 --max-bytes $4"
  if $NATS stream info "$1" >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    $NATS stream edit "$1" $edit_opts --force >/dev/null
    log "stream NATS '$1' mis à jour"
  else
    # shellcheck disable=SC2086
    $NATS stream add "$1" $edit_opts $CREATE_ONLY_OPTS --defaults >/dev/null
    log "stream NATS '$1' créé"
  fi
}

# Événements normalisés : Vector -> moteur
ensure_stream EVENTS 'events.>' "${EVENTS_STREAM_MAX_AGE:-24h}" "${EVENTS_STREAM_MAX_BYTES:-1GB}"
# Alertes : moteur -> alerting (phase 5) et SOAR (phase 6)
ensure_stream ALERTS 'alerts.>' "${ALERTS_STREAM_MAX_AGE:-7d}" "${ALERTS_STREAM_MAX_BYTES:-256MB}"
# Événements invalides rejetés par le moteur (lot 5) : gardés 7 jours pour analyse
# (raison dans l'en-tête Siem-Dlq-Reason), au lieu d'être jetés sans trace.
ensure_stream DLQ 'dlq.>' "${DLQ_STREAM_MAX_AGE:-7d}" "${DLQ_STREAM_MAX_BYTES:-256MB}"

# État de corrélation persistant du moteur (lot 8, ADR-0012) : bucket KV, une
# seule version par clé (l'instantané courant) ; 1 Mio au plus par valeur
# (taille maximale d'un message NATS).
if $NATS kv info CORRELATION >/dev/null 2>&1; then
  log "bucket KV 'CORRELATION' présent"
else
  $NATS kv add CORRELATION --history 1 --storage file --replicas 1 --max-bucket-size 64MiB --max-value-size 1MiB >/dev/null
  log "bucket KV 'CORRELATION' créé"
fi

log "initialisation terminée"
