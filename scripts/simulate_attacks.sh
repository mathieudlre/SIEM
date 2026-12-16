#!/usr/bin/env bash
# =============================================================================
# simulate_attacks.sh : rejoue des attaques connues CONTRE LE LAB UNIQUEMENT,
# puis affiche les alertes produites par le SIEM.
#
# Inspiré d'Atomic Red Team (https://github.com/redcanaryco/atomic-red-team) :
# un test par technique ATT&CK, petit, reproductible, sans charge réelle.
#
#   Scénario      Technique ATT&CK                         Méthode
#   bruteforce    T1110.001 Password Guessing (SSH)        RÉEL : hydra, attaquant -> victim-linux
#   portscan      T1046 Network Service Discovery          RÉEL : nmap, attaquant -> victim-linux
#   powershell    T1059.001 PowerShell (-Enc, IEX)         rejeu Sysmon (tests/samples/windows)
#   ad-account    T1136.002 Create Account: Domain         rejeu Security 4720
#   malicious-ip  T1078 Valid Accounts depuis une IP IOC   rejeu Security 4625 x6 + 4624 (203.0.113.77)
#   cloudtrail    T1685.002 Disable or Modify Cloud Log    rejeu CloudTrail StopLogging + DeleteTrail
#
# GARDE-FOUS : aucune cible n'est paramétrable. Les attaques réelles partent du
# conteneur « attacker » vers « victim-linux », sur le réseau interne siem-lab
# (sans route vers l'extérieur) ; le script vérifie le label siem.lab=true des
# deux conteneurs et le caractère interne du réseau avant de commencer. Les
# rejeux ne quittent jamais le poste : ils sont envoyés à Vector.
#
# Usage (depuis la racine du dépôt, stack démarrée ; Git Bash sous Windows) :
#   ./scripts/simulate_attacks.sh              tous les scénarios
#   ./scripts/simulate_attacks.sh portscan cloudtrail
#   ./scripts/simulate_attacks.sh --list
# Seuls bash et docker sont nécessaires sur le poste (curl et jq sont fournis
# par l'image siem-lab/init).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1   # Git Bash : ne pas convertir les chemins passés à docker

ALL="bruteforce portscan powershell ad-account malicious-ip cloudtrail"
if [ "${1:-}" = "--list" ]; then echo "$ALL" | tr ' ' '\n'; exit 0; fi
SCENARIOS="${*:-$ALL}"
for s in $SCENARIOS; do
  case " $ALL " in *" $s "*) ;; *) echo "scénario inconnu : $s (voir --list)" >&2; exit 2 ;; esac
done

env_value() { grep -E "^$1=" .env | head -n1 | cut -d= -f2- | tr -d '\r'; }
[ -f .env ] || { echo ".env introuvable : lancer le script depuis la racine du dépôt" >&2; exit 2; }
REPLAY_PASSWORD="$(env_value REPLAY_PASSWORD)"; export REPLAY_PASSWORD
OPENSEARCH_PASSWORD="$(env_value OPENSEARCH_ADMIN_PASSWORD)"; export OPENSEARCH_PASSWORD
LAB_PW="$(env_value LAB_VICTIM_PASSWORD)"

say()  { printf '\n\033[1;36m> %s\033[0m\n' "$*"; }
fail() { printf '\033[1;31m%s\033[0m\n' "$*" >&2; exit 1; }

# --- Garde-fous : on n'attaque que le lab -----------------------------------------
for c in siem-attacker siem-victim-linux; do
  label="$(docker inspect -f '{{ index .Config.Labels "siem.lab" }}' "$c" 2>/dev/null || true)"
  [ "$label" = "true" ] || fail "$c absent ou sans le label siem.lab=true : arrêt (cible hors lab ?)"
done
[ "$(docker network inspect -f '{{.Internal}}' siem-lab 2>/dev/null)" = "true" ] \
  || fail "le réseau siem-lab n'est pas « internal » : arrêt"
nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' siem-attacker)"
[ "$(echo $nets)" = "siem-lab" ] || fail "l'attaquant est relié à d'autres réseaux que siem-lab ($nets) : arrêt"

# Outils (curl, jq) de l'image d'initialisation, sur le réseau du SIEM ; le
# fichier d'événements arrive par l'entrée standard (aucun volume à monter).
tools() {
  docker compose --progress quiet run --rm --no-deps -T -e REPLAY_PASSWORD -e OPENSEARCH_PASSWORD \
    --entrypoint sh siem-init -c "$1"
}

# replay <source vector> <fichier> : horodate chaque événement à maintenant, puis
# l'envoie en NDJSON à l'entrée de rejeu de Vector (comme siemctl replay)
replay() {
  local source="$1" file="$2" ds; ds="$(basename "$file" .json)"
  tools "jq -c --arg ts \"\$(date -u +%Y-%m-%dT%H:%M:%S.000Z)\" --arg ds '$ds' '
      (if type == \"object\" and has(\"Records\") then .Records[]
       elif type == \"array\" then .[] else . end)
      | . + {\"@timestamp\": \$ts, \"siem_replay\": {\"dataset\": \$ds}}' \
    | curl -sf --cacert /certs/ca.crt -u \"replay:\$REPLAY_PASSWORD\" -H 'Content-Type: application/x-ndjson' \
        --data-binary @- https://vector:8080/$source -o /dev/null -w '%{http_code}'" < "$file"
  echo "  $file -> /$source"
}

START="$(date -u +%Y-%m-%dT%H:%M:%S.000Z)"
echo "Début : $START ; scénarios : $SCENARIOS"

for s in $SCENARIOS; do
  case "$s" in
    bruteforce)
      say "T1110.001 : bruteforce SSH (hydra, 8 mauvais mots de passe puis le bon)"
      # Liste par l'entrée standard : le mot de passe n'apparaît sur aucune ligne de commande
      printf '%s\n' 123456 password qwerty letmein admin welcome monkey dragon "$LAB_PW" \
        | docker compose exec -T attacker sh -c 'cat > /tmp/w.txt'
      docker compose exec -T attacker sh -c \
        "hydra -l alice -P /tmp/w.txt -t 1 -f -I ssh://victim-linux 2>&1 | grep -E 'valid password|completed' | sed 's/password: .*/password: (masqué)/'"
      ;;
    portscan)
      say "T1046 : scan de ports TCP (nmap -sS, ports 1-200)"
      docker compose exec -T attacker nmap -sS -Pn -T4 -p 1-200 victim-linux | grep -E 'scanned|open' || true
      ;;
    powershell)
      say "T1059.001 : PowerShell encodé (-NoP -W Hidden -Enc ... IEX DownloadString)"
      replay windows tests/samples/windows/powershell_encoded.json
      ;;
    ad-account)
      say "T1136.002 : création d'un compte de domaine (Security 4720)"
      replay windows tests/samples/windows/ad_account_created.json
      ;;
    malicious-ip)
      say "T1078 : échecs puis connexion réussie depuis 203.0.113.77 (IOC local)"
      replay windows tests/samples/windows/logon_bruteforce.json
      ;;
    cloudtrail)
      say "T1685.002 : désactivation de la journalisation CloudTrail (StopLogging, DeleteTrail)"
      replay cloudtrail tests/samples/cloudtrail/disable_logging.json
      ;;
  esac
done

say "Attente du traitement (30 s)..."
sleep 30

# Alertes produites depuis le début, par règle (OpenSearch, via le réseau du SIEM)
say "Alertes depuis $START"
tools "curl -s --cacert /certs/ca.crt -u \"admin:\$OPENSEARCH_PASSWORD\" -H 'Content-Type: application/json' \
  'https://opensearch:9200/siem-alerts-*/_search' -d '{
    \"size\": 0,
    \"query\": {\"range\": {\"@timestamp\": {\"gte\": \"$START\"}}},
    \"aggs\": {\"r\": {\"terms\": {\"field\": \"rule.name\", \"size\": 50},
      \"aggs\": {\"lvl\": {\"terms\": {\"field\": \"siem.level\", \"size\": 1}},
                 \"t\": {\"terms\": {\"field\": \"threat.technique.id\", \"size\": 3}}}}}}' \
  | jq -r '.aggregations.r.buckets[]
      | \"  \(.doc_count)\t\(.lvl.buckets[0].key // \"?\")\t\([.t.buckets[].key] | join(\",\"))\t\(.key)\"'"
echo
echo "Note : les corrélations (bruteforce, scan) restent muettes 15 min après un"
echo "déclenchement pour la même IP ; relancer plus tard pour les revoir."
