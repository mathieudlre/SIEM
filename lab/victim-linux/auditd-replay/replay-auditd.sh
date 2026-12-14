#!/bin/sh
# Rejoue des enregistrements auditd dans /var/log/audit/audit.log.
#
# Format du fichier source : "<groupe>|<enregistrement>"
#   - les lignes d'un même groupe forment UN événement d'audit (même numéro de
#     séquence, même horodatage), comme le noyau les produit ;
#   - @TS@ et @SEQ@ sont remplacés par l'heure courante et un numéro de séquence.
# Usage : replay-auditd [fichier]
set -eu
src="${1:-/opt/auditd-replay/sample.log}"
out=/var/log/audit/audit.log

seq=$(( $(date +%s) % 1000000 * 10 ))
group=""
ts=""
count=0
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue ;; esac
  g="${line%%|*}"
  rec="${line#*|}"
  if [ "$g" != "$group" ]; then
    group="$g"
    seq=$((seq + 1))
    ts="$(date +%s).$(date +%N | cut -c1-3)"
    count=$((count + 1))
  fi
  printf '%s\n' "$rec" | sed "s/@TS@/$ts/g; s/@SEQ@/$seq/g" >> "$out"
done < "$src"
echo "replay-auditd : $count événement(s) rejoué(s) dans $out"
