# Conteneur d'initialisation (one-shot) : certificats du lab (certs.sh), puis comptes,
# templates OpenSearch, ISM et streams NATS (init.sh), import des dashboards.
FROM natsio/nats-box:0.20.2 AS nats

FROM alpine:3.25.0
RUN apk add --no-cache curl jq openssl
COPY --from=nats /usr/local/bin/nats /usr/local/bin/nats
COPY init.sh /init.sh
COPY dashboards.sh /dashboards.sh
COPY certs.sh /certs.sh
RUN chmod +x /init.sh /dashboards.sh /certs.sh
ENTRYPOINT ["/init.sh"]
