#!/bin/sh
# Autorité de certification (CA) du lab et certificats TLS : one-shot, idempotent.
# Rien n'est versionné : les clés privées naissent et restent dans le volume
# Docker « certs ». Un certificat est (ré)émis s'il manque, s'il expire dans
# moins de 30 jours ou s'il n'a pas été signé par la CA actuelle.
#
# Organisation du volume (chaque service ne monte QUE son sous-dossier) :
#   private/ca.key                       clé de la CA (seul ce conteneur la voit)
#   public/ca.crt                        certificat de la CA : clients (Vector, moteur...)
#   opensearch/{node.crt,node.key,ca.crt} certificat du nœud OpenSearch (HTTP + transport)
#   admin/{admin.crt,admin.key,ca.crt}    super-administrateur OpenSearch ; client NATS de siem-init
#   nats/{server.crt,server.key,ca.crt}    serveur NATS (TLS, certificat client exigé)
#   vector/{replay.*,client.*,ca.crt}      entrée de rejeu HTTPS ; client NATS de Vector
#   engine|notify|soar|api/{client.*,ca.crt} client NATS de chaque service (soar : aussi
#                                         client de lab-agent, identité « siem-soar »)
#   lab-agent/{server.crt,server.key,ca.crt} API HTTPS de lab-agent (victim-linux)
#
# Identité d'un client = son subjectAltName DNS (nom du service) ; lab-agent
# n'accepte que « siem-soar » (ADR-0007).
set -eu
D=/certs
SUBJ="/O=SIEM-lab/OU=lab"
log() { echo "[certs] $*"; }

umask 077
SERVICES="nats vector engine notify soar api ai lab-agent"
mkdir -p "$D/private" "$D/public" "$D/opensearch" "$D/admin"
for s in $SERVICES; do mkdir -p "$D/$s"; done

if [ ! -s "$D/private/ca.key" ] || [ ! -s "$D/public/ca.crt" ]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$D/private/ca.key" 2>/dev/null
  openssl req -x509 -new -key "$D/private/ca.key" -sha256 -days 3650 \
    -subj "$SUBJ/CN=SIEM lab CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$D/public/ca.crt"
  log "autorité de certification créée (10 ans)"
fi

# issue <dossier> <nom> <CN> <usage étendu> [subjectAltName]
issue() {
  dir="$1" name="$2" cn="$3" eku="$4" san="${5:-}"
  crt="$D/$dir/$name.crt" key="$D/$dir/$name.key"
  if [ -s "$crt" ] && openssl x509 -checkend 2592000 -noout -in "$crt" >/dev/null \
     && openssl verify -CAfile "$D/public/ca.crt" "$crt" >/dev/null 2>&1; then
    log "$dir/$name.crt valide jusqu'au $(openssl x509 -enddate -noout -in "$crt" | cut -d= -f2)"
    return
  fi
  # PKCS#8 (« BEGIN PRIVATE KEY ») : le seul format accepté par OpenSearch
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$key" 2>/dev/null
  openssl req -new -key "$key" -subj "$SUBJ/CN=$cn" -out "/tmp/$name.csr"
  {
    echo "basicConstraints=CA:FALSE"
    echo "keyUsage=critical,digitalSignature,keyEncipherment"
    echo "extendedKeyUsage=$eku"
    [ -n "$san" ] && echo "subjectAltName=$san"
  } > "/tmp/$name.ext"
  openssl x509 -req -in "/tmp/$name.csr" -CA "$D/public/ca.crt" -CAkey "$D/private/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -days 730 -sha256 -extfile "/tmp/$name.ext" -out "$crt" 2>/dev/null
  log "$dir/$name.crt émis (CN=$cn, 2 ans)"
}

# Nœud OpenSearch : serveur HTTPS et transport (client + serveur entre nœuds)
issue opensearch node opensearch "serverAuth,clientAuth" \
  "DNS:opensearch,DNS:siem-opensearch,DNS:localhost,IP:127.0.0.1"
# Super-administrateur : seul autorisé à modifier les comptes réservés (admin_dn)
issue admin admin siem-admin "clientAuth"

# TLS interne (ADR-0007) : serveurs
issue nats server nats "serverAuth" "DNS:nats,DNS:siem-nats,DNS:localhost,IP:127.0.0.1"
issue vector replay vector "serverAuth" "DNS:vector,DNS:siem-vector,DNS:localhost,IP:127.0.0.1"
issue lab-agent server victim-linux "serverAuth" "DNS:victim-linux"
# ... et clients (identité dans le subjectAltName)
issue vector client vector "clientAuth" "DNS:vector"
issue engine client siem-engine "clientAuth" "DNS:siem-engine"
issue notify client siem-notify "clientAuth" "DNS:siem-notify"
issue soar client siem-soar "clientAuth" "DNS:siem-soar"
# API interne du SOAR (cliente : siem-api) et écoute interne de siem-api (cliente : siem-soar), lot 6b
issue soar server siem-soar "serverAuth" "DNS:siem-soar"
issue api server siem-api "serverAuth" "DNS:siem-api"
issue api client siem-api "clientAuth" "DNS:siem-api"
issue ai client siem-ai "clientAuth" "DNS:siem-ai"          # UEBA (lot 11) : client NATS
issue ai server siem-ai "serverAuth" "DNS:siem-ai"          # assistant (lot 12) : écoute pour siem-api

cp "$D/public/ca.crt" "$D/opensearch/ca.crt"
cp "$D/public/ca.crt" "$D/admin/ca.crt"
for s in $SERVICES; do cp "$D/public/ca.crt" "$D/$s/ca.crt"; done

# Droits : OpenSearch tourne sous l'UID 1000 ; les clients (UID quelconque) ne
# lisent que public/ca.crt.
chmod 755 "$D" "$D/public"
chmod 644 "$D/public/ca.crt"
chmod 700 "$D/private" "$D/admin" "$D/opensearch"
chmod 600 "$D/private/ca.key" "$D/admin/"* "$D/opensearch/node.key"
chmod 644 "$D/opensearch/node.crt" "$D/opensearch/ca.crt"
chown -R 1000:1000 "$D/opensearch"
# Services Rust de l'image siem-lab/engine : utilisateur « siem » (uid 10001).
# NATS, Vector et lab-agent tournent en root dans leur conteneur.
for s in $SERVICES; do
  chmod 700 "$D/$s"
  chmod 644 "$D/$s/"*.crt
  chmod 600 "$D/$s/"*.key
done
for s in engine notify soar api ai; do chown -R 10001:10001 "$D/$s"; done
log "certificats prêts"
