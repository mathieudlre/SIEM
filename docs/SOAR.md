# Réponse automatisée (SOAR) : modes, comptes, rôles et journal d'audit

Ce document décrit le parcours d'une action de réponse, de l'alerte à son exécution, et les contrôles qui l'encadrent. Les décisions de conception sont dans [ADR-0006](adr/0006-authentification-rbac.md) (comptes et rôles), [ADR-0007](adr/0007-mtls-interne.md) (TLS mutuel vers l'agent) et [ADR-0008](adr/0008-journal-audit-chaine.md) (journal d'audit).

## 1. Parcours d'une action

```mermaid
sequenceDiagram
    participant N as NATS (alerts.*)
    participant S as siem-soar
    participant P as siem-api + journal en base
    participant H as Analyste (navigateur ou siemctl)
    participant G as lab-agent (victim-linux)
    N->>S: alerte
    S->>S: playbooks concernés, cible validée, mode effectif
    S->>P: soar.propose (mTLS :9106, acteur siem-soar imposé)
    H->>P: approuver (compte nominatif, rôle responder, :9104)
    P->>P: soar.approve.request (AVANT d'agir)
    P->>S: décision + nom du compte (mTLS :9102, identité siem-api)
    alt action sensible, 1re approbation
        S-->>P: 1/2 approbation
    else approbations suffisantes
        S->>G: HTTPS, certificat client « siem-soar » + jeton
        G-->>S: résultat + données de retour arrière
        S-->>P: action exécutée (ou échec)
    end
    P->>P: soar.approve (succès ou échec)
```

Depuis le lot 6b, **aucun humain ne parle directement au SOAR** : son API (:9102) n'est servie qu'en TLS mutuel à la seule identité `siem-api`, et son port n'est plus publié. `siem-api` authentifie l'analyste, vérifie son rôle, journalise, puis transmet. Le SOAR garde ses propres règles (mode, expiration, quatre yeux).

## 2. Modes

| Mode | Effet |
|---|---|
| `dry-run` | Rien n'est exécuté : statut `simulated` |
| `approval` | Attente d'une décision humaine (`pending_approval`), expiration après `SOAR_APPROVAL_TTL_SECS` |
| `auto` | Exécution immédiate, **sauf action sensible** (voir §4), ramenée à `approval` |

Mode effectif = le **plus prudent** entre le playbook et le plafond global `SOAR_MAX_MODE` (`dry-run` par défaut). Le plafond s'applique aussi au moment de l'approbation.

## 3. Comptes nominatifs et rôles

Il n'y a plus de jeton partagé (`SOAR_API_TOKEN` a disparu au lot 4) : chaque personne a **son** compte, et c'est l'identité authentifiée, jamais un nom saisi, qui signe la décision.

| Rôle | Lire les actions | Approuver, refuser, défaire |
|---|---|---|
| `viewer` | ✅ | ❌ (403, refus journalisé) |
| `analyst` | ✅ | ❌ (statuts et incidents aux lots 6 et 7) |
| `responder` | ✅ | ✅ |
| `admin` | ✅ | ✅ (les quatre yeux s'appliquent aussi) |

**Fichier d'utilisateurs** : `secrets/siem-users.yml`, hors git (dossier `secrets/` ignoré), créé vide par `./scripts/init_env.ps1`, monté en secret Docker dans `siem-api` (seul service qui authentifie les analystes depuis le lot 6b) et relu toutes les 10 s. Mots de passe hachés en **Argon2id** (m = 19 Mio, t = 2, p = 1) ; jetons d'API conservés par leur empreinte SHA-256 (secret aléatoire de 256 bits).

```powershell
cargo run -q -p siemctl -- user add alice --role responder
```

Le mot de passe (12 caractères au moins) est demandé sans écho, et le jeton d'API est affiché **une seule fois**. Relancer `user add` sur un compte existant renouvelle son mot de passe et son jeton. `user remove <nom>` révoque le compte : ses sessions ouvertes et son jeton sont refusés au plus tard 10 s après, car l'identité est réévaluée à chaque requête. `user list` liste les comptes, sans aucun secret.

**Navigateur** (http://localhost:9104, section « Actions de réponse » de siem-api) : page de connexion, puis cookie de session `HttpOnly`, `SameSite=Strict`, valable 8 h, conservé côté serveur par son empreinte. Le bouton *Se déconnecter* invalide la session.

**`siemctl`** : jeton personnel dans la variable `SIEM_API_TOKEN` (jamais dans `.env`).

```powershell
$env:SIEM_API_TOKEN = '<jeton>'; cargo run -q -p siemctl -- soar approve <id>
```

**Limitation des essais** : 5 échecs en 15 min verrouillent le compte **et** l'adresse source pendant 15 min (HTTP 429), même avec le bon mot de passe ensuite. Un compte inexistant coûte le même temps de vérification Argon2id qu'un vrai : le temps de réponse ne révèle pas quels comptes existent.

**Protections web** : en-tête `X-SIEM-Request` exigé sur toute requête POST de l'API (anti-CSRF) ; `Content-Security-Policy`, `X-Frame-Options: DENY`, `nosniff`, `no-store` ; données d'alerte insérées par `textContent` uniquement.

## 4. Quatre yeux

Une action **sensible** exige **deux approbations de deux personnes distinctes** : `isolate_host` toujours, et toute action marquée `sensitive: true` dans son playbook :

```yaml
actions:
  - type: block_ip
    agent: victim-linux
    target_field: source.ip
    sensitive: true
```

- 1re approbation : l'action reste `pending_approval` (« approbation 1/2 »), rien n'est exécuté.
- La même personne ne peut pas donner la seconde (HTTP 409), quel que soit son rôle, `admin` compris.
- Une action sensible n'est **jamais** exécutée en mode `auto`.

## 5. Journal d'audit chaîné

Depuis le lot 6b : table `audit_log` de PostgreSQL, tenue par `siem-api` (voir [API.md](API.md) §5). La base refuse toute modification ou suppression. L'index OpenSearch `siem-audit` contient l'historique des lots 4 à 6a : il est figé et reste vérifiable avec `siemctl audit verify`. Un **nouvel** enregistrement par fait, jamais de mise à jour.

| Action | Auteur | Quand |
|---|---|---|
| `login.success`, `login.failure`, `login.locked`, `logout` | humain | connexion |
| `authz.denied` | humain | rôle insuffisant |
| `soar.<décision>.request` | humain | **avant** d'agir : si l'écriture échoue, la décision est refusée (503) |
| `soar.approve`, `soar.reject`, `soar.rollback` | humain | résultat (succès ou échec, détail) |
| `soar.propose`, `soar.auto_execute`, `soar.expire` | `siem-soar` | décisions du service, transmises à `siem-api` en mTLS (acteur imposé par `siem-api`) |

Champs : `seq`, `@timestamp`, `actor`, `actor_type` (`human`, `service`, `ai`), `action`, `outcome` (`success`, `failure`, `denied`), `object_type`, `object_id`, `details`, `prev_hash`, `hash`, avec `hash = SHA-256(prev_hash, "\n", JSON canonique de l'enregistrement sans hash)`.

**Vérifier la chaîne en service** (compte `admin`) : `GET http://localhost:9104/api/audit/verify`. **Vérifier l'historique OpenSearch** (CA exportée par `./scripts/export_ca.ps1`) :

```powershell
cargo run -q -p siemctl -- audit verify
```

Le résultat donne le nombre d'enregistrements, la **tête de chaîne** et la première rupture éventuelle (modification, suppression ou insertion). `--expect-head <empreinte>` compare la tête à une ancre notée ailleurs.

**Droits** : depuis le lot 6b, le compte OpenSearch `siem-soar` n'a plus aucun droit d'écriture sur `siem-audit` (vérifié par `check_phase7.ps1`). Le SOAR ne peut écrire dans le journal en base que par l'écoute interne de `siem-api`, sous son propre nom et dans le domaine `soar.*`.

L'alerte d'exploitation `SiemJournalAuditEnEchec` (critique) se déclenche quand l'écriture du journal échoue.

## 6. Comptes OpenSearch des analystes

Pour OpenSearch Dashboards, chaque analyste a son compte, créé par :

```powershell
./scripts/add_os_user.ps1 -Name alice -Role soc_analyst
```

| Rôle OpenSearch | Droits |
|---|---|
| `soc_analyst` | Lecture de `siem-events-*`, `siem-alerts-*`, `siem-health-*`, `siem-soar-actions` ; Dashboards |
| `soc_engineer` | Idem + lecture de `siem-audit` |

Le compte `admin` reste réservé à l'administration.

## 7. Vérifications

- Tests Rust : rôles par route, CSRF, cookie de session, verrouillage, révocation d'une session, quatre yeux, chaînage (modification, suppression, insertion, réécriture d'empreinte).
- `check_phase6.ps1` : parcours complet avec des comptes nominatifs temporaires (deux `responder`, un `viewer`), quatre yeux sur l'isolement, journal vérifié.
- `check_phase7.ps1` : droits du journal, détection d'une falsification sur une **copie** du journal, rôles `soc_analyst` et `soc_engineer`.
