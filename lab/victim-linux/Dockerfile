# syntax=docker/dockerfile:1
# Victime Linux du lab : sshd + rsyslog + lab-agent (agent de réponse, façon EDR).
# Les logs sont transférés à Vector en syslog RFC 5424 sur TCP.
#
# auditd n'est PAS lancé ici : sous Docker Desktop (WSL2), le démon Docker vit
# dans un namespace PID qui n'est pas celui du noyau, et le noyau refuse la
# configuration de l'audit hors du namespace initial (EPERM, même en --privileged).
# Les enregistrements d'audit sont donc REJOUÉS (replay-auditd) dans
# /var/log/audit/audit.log ; la suite de la chaîne est identique à la réalité.

# --- Étape 1 : compilation de lab-agent depuis le workspace Rust ----------------
# Contexte supplémentaire « engine » (docker-compose : additional_contexts). On ne
# copie que les sources : le dossier target/ du poste (plusieurs Go) n'est pas envoyé.
FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS agent
WORKDIR /src
COPY --from=engine Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY --from=engine crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p lab-agent \
 && cp target/release/lab-agent /usr/local/bin/lab-agent

# --- Étape 2 : la victime -----------------------------------------------------
FROM debian:13.8-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server rsyslog sudo procps iproute2 nftables \
 && rm -rf /var/lib/apt/lists/*

# Utilisateur du lab : mot de passe injecté au démarrage depuis .env,
# sudo sans mot de passe (configuration volontairement faible : c'est une victime).
RUN useradd -m -s /bin/bash alice \
 && echo 'alice ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/alice \
 && chmod 0440 /etc/sudoers.d/alice

# pam_loginuid exige CAP_AUDIT_CONTROL, absent d'un conteneur : en "required",
# sshd refuserait toute connexion. On le passe en "optional".
RUN sed -i 's/^session\s\+required\s\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd

COPY sshd_config   /etc/ssh/sshd_config.d/10-lab.conf
COPY rsyslog.conf  /etc/rsyslog.conf
COPY entrypoint.sh /entrypoint.sh
COPY --from=agent /usr/local/bin/lab-agent /usr/local/bin/lab-agent
COPY auditd-replay/sample.log       /opt/auditd-replay/sample.log
COPY auditd-replay/replay-auditd.sh /usr/local/bin/replay-auditd
RUN chmod +x /entrypoint.sh /usr/local/bin/replay-auditd \
 && mkdir -p /run/sshd /var/spool/rsyslog /var/log/audit

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
