# syntax=docker/dockerfile:1
# Image des binaires Rust (moteur, notificateur) : build multi-étapes.
# BIN choisit le binaire : siem-engine (défaut) ou siem-notify.
#   1. "build"   : toolchain Rust complète (~1,5 Go), compile le binaire ;
#   2. "runtime" : Debian minimale + le binaire seul (~100 Mo), utilisateur non root.
# Les règles ne sont PAS dans l'image : elles sont montées en lecture seule
# (./rules -> /etc/siem/rules), on les modifie sans reconstruire.

FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
ARG BIN=siem-engine
WORKDIR /src
COPY . .
# Caches BuildKit : registre cargo et dossier target réutilisés d'un build à l'autre
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p ${BIN} \
 && cp target/release/${BIN} /usr/local/bin/${BIN}

FROM debian:13.8-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime
ARG BIN=siem-engine
# upgrade : correctifs de sécurité Debian publiés après l'image de base (le scan
# Trivy de la CI échoue sur toute vulnérabilité HIGH/CRITICAL corrigée non appliquée)
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin siem
COPY --from=build /usr/local/bin/${BIN} /usr/local/bin/${BIN}
# Point d'entrée commun, quel que soit le binaire
RUN ln -s /usr/local/bin/${BIN} /usr/local/bin/app
USER siem
ENTRYPOINT ["/usr/local/bin/app"]
