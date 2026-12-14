#!/bin/sh
set -eu

# Mot de passe du compte de lab, lu dans l'environnement (jamais dans l'image)
if [ -n "${LAB_VICTIM_PASSWORD:-}" ]; then
  echo "alice:${LAB_VICTIM_PASSWORD}" | chpasswd
fi

# Fichier d'audit vide au démarrage : rsyslog (imfile) le suit, replay-auditd y écrit
touch /var/log/audit/audit.log

rm -f /run/rsyslogd.pid
rsyslogd

# Agent de réponse (API sur le port 7070, appelée par le SOAR uniquement).
# Root : il verrouille des comptes et pilote le firewall local (nftables).
/usr/local/bin/lab-agent &

ssh-keygen -A >/dev/null
# -D : premier plan (PID 1 du conteneur). Pas de -e : on veut les logs dans syslog.
exec /usr/sbin/sshd -D
