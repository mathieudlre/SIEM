# Poste attaquant du lab. Il n'est relié qu'au réseau "lab" (internal) :
# il ne peut viser que les conteneurs du lab, jamais Internet ni ton réseau.
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

# nmap-scripts / nmap-nselibs : moteur de scripts NSE (paquets séparés sous Alpine ;
# sans eux, "nmap --script ..." ne lance silencieusement aucun script)
RUN apk add --no-cache openssh-client sshpass nmap nmap-scripts nmap-nselibs hydra curl bash

CMD ["sleep", "infinity"]
