# Suricata du lab : image officielle + règles ET Open téléchargées AU BUILD.
# À l'exécution, Suricata partage l'espace réseau de victim-linux (réseau "lab"
# sans accès Internet) : il ne pourrait pas mettre ses règles à jour lui-même.
# Mettre à jour les règles = reconstruire l'image (docker compose build suricata).
FROM jasonish/suricata:8.0.9@sha256:d9c4e269b2b461f7dad9a4a69ca5d94e41abaa05524e48e2aac3f837b1a169e4

COPY local.rules /etc/suricata/rules/local.rules
# ET Open (Proofpoint, gratuit) + règles du lab, fusionnées dans suricata.rules
RUN suricata-update --no-test --local /etc/suricata/rules/local.rules \
 && ls -la /var/lib/suricata/rules/suricata.rules
