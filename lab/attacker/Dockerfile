# Poste attaquant du lab. Il n'est relié qu'au réseau "lab" (internal) :
# il ne peut viser que les conteneurs du lab, jamais Internet ni ton réseau.
FROM alpine:3.25.0

RUN apk add --no-cache openssh-client sshpass nmap hydra curl bash

CMD ["sleep", "infinity"]
