# ADR-0007 — mTLS interne avec la CA du lab

- **Statut :** Accepté le 2026-12-14 (validation du plan de phase 2)
- **Date :** 2026-12-14

## Contexte
Constats SEC-02 et SEC-04 : SOAR → agent, rejeu → Vector et NATS circulent en clair ; les deux premiers traversent `siem-lab`, où l'attaquant du lab est présent avec `NET_RAW`.

## Décision
- `certs-init` émet en plus des certificats **serveur** (`lab-agent`, `vector-replay`, `nats`, `siem-soar`) et **client** (`siem-soar`, `siem-api`, `siemctl`, chaque service NATS).
- **lab-agent** : TLS + certificat client obligatoire (`CN=siem-soar`), **en plus** du jeton et du filtrage d'adresse (défense en profondeur).
- **Vector `http_server`** (rejeu) : TLS ; Basic conservé.
- **NATS** : TLS sur 4222, vérification du certificat client (`verify: true`).
- **siem-soar API** : n'accepte que `siem-api` (certificat client) après la bascule de l'ADR-0005.
- Rotation : réémission automatique à J-30 (déjà le comportement de `certs-init`).

## Alternatives
- Retirer `NET_RAW` à l'attaquant : casse les scans SYN du lab, ne protège pas d'un autre conteneur compromis.
- WireGuard / maillage de services : trop lourd pour le besoin.

## Validation
Depuis `attacker` : requête sans certificat client vers `victim-linux:7070` refusée au niveau TLS ; `openssl s_client` montre la chaîne de la CA du lab ; `check_phase6.ps1` et `check_phase7.ps1` verts.

## Mise en œuvre (lot 3, 2026-12-16)
- **Identité d'un client** : nom du service dans le `subjectAltName` DNS de son certificat (le CN n'est pas utilisé pour l'identité). `lab-agent` vérifie la chaîne pendant la poignée de main, puis exige `siem-soar` (`LAB_AGENT_CLIENT_NAME`) ; un certificat du lab au nom d'un autre service est refusé.
- **Code partagé** dans `siem-auth` : fonctionnalité `tls` (configuration serveur rustls à certificat client obligatoire, contrôle d'identité via `rustls-webpki`) et fonctionnalité `nats` (options TLS des clients NATS, lues dans `NATS_CA_FILE`, `NATS_CERT_FILE`, `NATS_KEY_FILE`). Fournisseur cryptographique aws-lc, installé explicitement : ring est aussi compilé (async-nats) et rustls refuse sinon de choisir.
- **NATS** : `verify: true`, sans `allow_non_tls` ; `siem-init` et les scripts de contrôle utilisent le certificat client `admin/`.
- **Rejeu Vector** : HTTPS, Basic conservé, **sans** certificat client ; `siemctl` vérifie le serveur avec la CA du lab (`lab-ca.crt`, `scripts/export_ca.ps1`).
- **Reporté au lot 6** : certificat client de `siemctl` et restriction de l'API `siem-soar` à `siem-api` (DEBT-12). Rien ne les utilise encore ; les ajouter maintenant serait de la configuration morte.
- **Hors périmètre** : syslog du lab vers Vector reste en clair (DEBT-11).
- **Validation constatée** : depuis `attacker`, l'agent rompt la poignée de main sans certificat client (alerte TLS 116) et ne répond plus en HTTP ; `openssl s_client` vérifie la chaîne CA du lab → `victim-linux` ; les quatre clients NATS sont en TLS 1.3 ; `check_phase1/3/6/7.ps1` verts. Le test d'usurpation ARP prévu au modèle de menace n'a pas été réalisé.
