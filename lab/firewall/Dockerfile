# Firewall du lab : nftables + ulogd2 (journal JSON), dans l'espace réseau de
# victim-linux. Il filtre et journalise le trafic ENTRANT sur ce serveur.
# En phase 6, le SOAR bloquera des IP en les ajoutant au set "blocklist4".
FROM debian:13.8-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nftables ulogd2 ulogd2-json \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/log/lab-firewall

COPY ruleset.nft /etc/lab-firewall/ruleset.nft
COPY ulogd.conf  /etc/ulogd.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
