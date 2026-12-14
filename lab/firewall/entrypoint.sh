#!/bin/sh
set -eu
nft -f /etc/lab-firewall/ruleset.nft
echo "lab-firewall : règles chargées"
nft list chain inet lab_fw input
# Premier plan (PID 1) : pas de -d
exec ulogd -c /etc/ulogd.conf
