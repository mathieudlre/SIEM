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

## Mise en œuvre (lot 4, 2026-12-17)
- **Fichier d'utilisateurs** : `secrets/siem-users.yml` (hors git), secret Docker `siem_users`, relu par `siem-soar` toutes les 10 s ; géré par `siemctl user add | remove | list`. Mots de passe Argon2id (paramètres par défaut de la crate `argon2` 0.6 : m = 19 Mio, t = 2, p = 1). Jetons d'API : secret aléatoire de 256 bits, conservé par son **SHA-256** (un hachage lent est inutile pour un secret de cette entropie, et rendrait chaque requête coûteuse).
- **Rôles** hiérarchiques `viewer` < `analyst` < `responder` < `admin`. Pour le SOAR, lire exige `viewer` et décider `responder`. `analyst` n'a pas encore de droit propre (statuts, incidents : lots 6 et 7).
- **Quatre yeux** : deux personnes distinctes pour `isolate_host` et toute action `sensitive: true` ; une action sensible n'est jamais exécutée en `auto`.
- **Sessions** : cookie `HttpOnly`, `SameSite=Strict`, 8 h, conservées en mémoire par leur empreinte (perdues au redémarrage) ; **identité réévaluée à chaque requête** : suppression ou changement de rôle effectifs sous 10 s. Pas d'attribut `Secure` tant que la page est en HTTP (DEBT-12).
- **Limitation** : 5 échecs en 15 min → 15 min de verrouillage par compte et par adresse ; vérification factice pour un compte inexistant (pas d'énumération par le temps de réponse).
- **Le jeton partagé `SOAR_API_TOKEN` est supprimé**, sans période de compatibilité : `siemctl` utilise le jeton personnel (`SIEM_API_TOKEN`). L'ancienne clé de `.env` n'est plus lue.
- **OpenSearch** : rôles `soc_analyst` et `soc_engineer` (rôles « backend »), comptes créés par `scripts/add_os_user.ps1`.
- **Hors périmètre de ce lot** : compte de service `ai` (lot 12), OIDC.
