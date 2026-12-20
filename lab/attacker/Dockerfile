# Poste attaquant du lab. Il n'est relié qu'au réseau "lab" (internal) :
# il ne peut viser que les conteneurs du lab, jamais Internet ni ton réseau.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# nmap-scripts / nmap-nselibs : moteur de scripts NSE (paquets séparés sous Alpine ;
# sans eux, "nmap --script ..." ne lance silencieusement aucun script)
RUN apk add --no-cache openssh-client sshpass nmap nmap-scripts nmap-nselibs hydra curl bash

CMD ["sleep", "infinity"]
