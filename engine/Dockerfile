# syntax=docker/dockerfile:1
# Image du moteur : build multi-étapes.
#   1. "build"   : toolchain Rust complète (~1,5 Go), compile le binaire ;
#   2. "runtime" : Debian minimale + le binaire seul (~100 Mo), utilisateur non root.
# Les règles ne sont PAS dans l'image : elles sont montées en lecture seule
# (./rules -> /etc/siem/rules), on les modifie sans reconstruire.

FROM rust:1.100.1-slim-trixie AS build
WORKDIR /src
COPY . .
# Caches BuildKit : registre cargo et dossier target réutilisés d'un build à l'autre
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p siem-engine \
 && cp target/release/siem-engine /usr/local/bin/siem-engine

FROM debian:13.8-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin siem
COPY --from=build /usr/local/bin/siem-engine /usr/local/bin/siem-engine
USER siem
EXPOSE 9100
ENTRYPOINT ["/usr/local/bin/siem-engine"]
