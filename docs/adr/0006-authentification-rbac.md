# ADR-0006 — Comptes locaux Argon2id et rôles ; OIDC en option

- **Statut :** Accepté le 2026-12-14 (validation du plan de phase 2)
- **Date :** 2026-12-14

## Contexte
Constat SEC-01 : un jeton unique ouvre le SOAR et le nom de l'analyste est saisi librement. Il faut l'imputabilité, le moindre privilège et la double validation pour les actions sensibles, sans imposer un fournisseur d'identité lourd à un lab.

## Décision
- **Fichier d'utilisateurs** monté en secret (`/run/secrets/siem_users`), **hors git** ; un exemple versionné. Mots de passe hachés en **Argon2id** ; jetons d'API par utilisateur (hachés eux aussi) pour `siemctl`.
- **Rôles** :

| Rôle | Droits |
|---|---|
| `viewer` | Lire alertes, incidents, actions |
| `analyst` | + changer le statut, assigner, commenter, créer des incidents, demander une analyse IA |
| `responder` | + approuver / refuser / défaire une action SOAR |
| `admin` | + gérer les playbooks et la configuration ; **ne peut pas** approuver seul `isolate_host` |

- **Quatre yeux** pour `isolate_host` et toute action marquée `sensitive` : deux approbateurs distincts, ou un approbateur différent de l'auteur de la demande.
- Sessions navigateur par cookie `HttpOnly`, `SameSite=Strict`, durée limitée ; anti-CSRF conservé.
- Limitation des tentatives de connexion ; journalisation de chaque connexion et décision (ADR-0008).
- Comptes OpenSearch Dashboards nominatifs avec rôles `soc_analyst` (lecture `siem-*`) et `soc_engineer` ; le compte `admin` est réservé à l'administration.
- **Les agents IA n'ont pas de compte humain** : un compte de service `ai` au rôle `viewer` restreint (ADR-0009).

## Alternatives
- **OIDC (Keycloak, Authentik)** : réaliste en entreprise ; ajouté plus tard en option derrière la même crate `siem-auth`.
- **Proxy d'authentification** devant les services : n'apporte pas les rôles applicatifs.

## Validation
Tests unitaires : rôle insuffisant → 403 ; même utilisateur ne peut pas donner les deux approbations ; mot de passe faux → 401 et compteur ; nom d'auteur dans le journal = identité authentifiée (jamais saisie).
