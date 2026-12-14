# Victime Linux du lab : sshd + rsyslog.
# Les logs sont transférés à Vector en syslog RFC 5424 sur TCP.
#
# auditd n'est PAS lancé ici : sous Docker Desktop (WSL2), le démon Docker vit
# dans un namespace PID qui n'est pas celui du noyau, et le noyau refuse la
# configuration de l'audit hors du namespace initial (EPERM, même en --privileged).
# Les enregistrements d'audit sont donc REJOUÉS (replay-auditd) dans
# /var/log/audit/audit.log ; la suite de la chaîne est identique à la réalité.
FROM debian:13.8-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server rsyslog sudo procps iproute2 \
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
COPY auditd-replay/sample.log       /opt/auditd-replay/sample.log
COPY auditd-replay/replay-auditd.sh /usr/local/bin/replay-auditd
RUN chmod +x /entrypoint.sh /usr/local/bin/replay-auditd \
 && mkdir -p /run/sshd /var/spool/rsyslog /var/log/audit

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
