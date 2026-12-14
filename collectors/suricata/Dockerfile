# Suricata du lab : image officielle + règles ET Open téléchargées AU BUILD.
# À l'exécution, Suricata partage l'espace réseau de victim-linux (réseau "lab"
# sans accès Internet) : il ne pourrait pas mettre ses règles à jour lui-même.
# Mettre à jour les règles = reconstruire l'image (docker compose build suricata).
FROM jasonish/suricata:8.0.8@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3

COPY local.rules /etc/suricata/rules/local.rules
# ET Open (Proofpoint, gratuit) + règles du lab, fusionnées dans suricata.rules
RUN suricata-update --no-test --local /etc/suricata/rules/local.rules \
 && ls -la /var/lib/suricata/rules/suricata.rules
