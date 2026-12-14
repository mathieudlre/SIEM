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
