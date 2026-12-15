# Conteneur d'initialisation (one-shot) : certificats du lab (certs.sh), puis comptes,
# templates OpenSearch, ISM et streams NATS (init.sh), import des dashboards.

# CLI nats : binaire officiel de la release, vérifié par son SHA-256 publié
# (https://github.com/nats-io/natscli/releases). nats-box 0.20.2 embarquait la
# CLI 0.5.1, compilée avec une version vulnérable de golang.org/x/net.
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS nats
ARG TARGETARCH=amd64
ARG NATS_CLI_VERSION=0.5.2
ARG NATS_CLI_SHA256_amd64=9dddf92072bba154c11a08165718fb6ee42af1f25ce4f1bb284d2fc141abcff2
ARG NATS_CLI_SHA256_arm64=7ecb342d66e67eb236d634cd8e9741ab69c53063dc0020e7e4cde05669533404
RUN apk add --no-cache curl unzip \
 && name="nats-${NATS_CLI_VERSION}-linux-${TARGETARCH}" \
 && curl -fsSLo /tmp/nats.zip "https://github.com/nats-io/natscli/releases/download/v${NATS_CLI_VERSION}/${name}.zip" \
 && eval "sum=\$NATS_CLI_SHA256_${TARGETARCH}" \
 && echo "${sum}  /tmp/nats.zip" | sha256sum -c - \
 && unzip -j /tmp/nats.zip "${name}/nats" -d /usr/local/bin

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk upgrade --no-cache && apk add --no-cache curl jq openssl
COPY --from=nats /usr/local/bin/nats /usr/local/bin/nats
COPY init.sh /init.sh
COPY dashboards.sh /dashboards.sh
COPY certs.sh /certs.sh
COPY volumes.sh /volumes.sh
RUN chmod +x /init.sh /dashboards.sh /certs.sh /volumes.sh
ENTRYPOINT ["/init.sh"]
