# Conteneur d'initialisation (one-shot) : certificats du lab (certs.sh), puis comptes,
# templates OpenSearch, ISM et streams NATS (init.sh), import des dashboards.

# CLI nats, compilée depuis ses sources (lot 3 bis). La dernière release (0.5.2)
# embarque Go 1.27.4 et golang.org/x/net 0.63.0, concernés par des CVE HIGH
# corrigées depuis (bibliothèque standard Go et x/net : en-têtes HTTP, MIME,
# noms de domaine Unicode). On recompile la même version avec Go 1.27.5 et
# x/net 0.64.0. Archive des sources vérifiée par son SHA-256 ; modules Go
# vérifiés par go.sum et la base de sommes publique (sum.golang.org).
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS nats
ARG NATS_CLI_VERSION=0.5.2
ARG NATS_CLI_SRC_SHA256=6a735b879a19a7abaa4b45e512f23ddb7df6e8f1cd14b32091cd8568e4e94f63
ARG X_NET_VERSION=v0.64.0
WORKDIR /src
RUN wget -qO /tmp/natscli.tar.gz "https://github.com/nats-io/natscli/archive/refs/tags/v${NATS_CLI_VERSION}.tar.gz" \
 && echo "${NATS_CLI_SRC_SHA256}  /tmp/natscli.tar.gz" | sha256sum -c - \
 && tar xzf /tmp/natscli.tar.gz --strip-components=1 \
 && go get "golang.org/x/net@${X_NET_VERSION}" \
 && go mod tidy \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${NATS_CLI_VERSION}" -o /usr/local/bin/nats ./nats

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk upgrade --no-cache && apk add --no-cache curl jq openssl
COPY --from=nats /usr/local/bin/nats /usr/local/bin/nats
COPY init.sh /init.sh
COPY dashboards.sh /dashboards.sh
COPY certs.sh /certs.sh
COPY volumes.sh /volumes.sh
RUN chmod +x /init.sh /dashboards.sh /certs.sh /volumes.sh
ENTRYPOINT ["/init.sh"]
