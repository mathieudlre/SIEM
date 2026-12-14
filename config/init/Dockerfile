# Conteneur d'initialisation (one-shot) : templates OpenSearch, ISM, streams NATS.
FROM natsio/nats-box:0.20.2 AS nats

FROM alpine:3.25.0
RUN apk add --no-cache curl jq
COPY --from=nats /usr/local/bin/nats /usr/local/bin/nats
COPY init.sh /init.sh
RUN chmod +x /init.sh
ENTRYPOINT ["/init.sh"]
