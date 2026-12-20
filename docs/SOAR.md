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

## Annexe — Prise en main (déplacée du README au lot 9)

### Réponse automatisée (SOAR)

Le service `siem-soar` lit les alertes sur NATS, avec son propre compte en lecture seule. Pour chaque alerte, il cherche les playbooks qui la concernent et **propose** leurs actions. Une action n'est exécutée que par un **agent** installé sur la machine visée : `lab-agent`, sur `victim-linux`.

#### Les trois modes

| Mode | Ce qui se passe |
|---|---|
| `dry-run` | Rien n'est exécuté. L'action est journalisée avec le statut `simulated` (« aurait pu bloquer… ») |
| `approval` | L'action attend la décision d'un analyste (`pending_approval`). Sans décision dans le délai `SOAR_APPROVAL_TTL_SECS` (1 h), elle expire |
| `auto` | L'action est exécutée immédiatement, sauf une action **sensible** (isolement), qui exige toujours deux approbations |

Le **mode effectif** d'une action est le **plus prudent** des deux réglages : celui du playbook et le plafond global `SOAR_MAX_MODE` de `.env`. Ce plafond vaut `dry-run` par défaut : **tant qu'on n'y touche pas, rien n'est jamais exécuté**, quel que soit le mode écrit dans les playbooks. Le plafond s'applique aussi au moment de l'approbation : une action proposée en `approval` ne peut plus être exécutée si le plafond est redescendu à `dry-run`.

Pour essayer le mode `approval` sans modifier `.env`, le temps d'une session PowerShell :

```powershell
$env:SOAR_MAX_MODE = 'approval'; docker compose up -d siem-soar
```

Et pour revenir au réglage de `.env` :

```powershell
Remove-Item env:SOAR_MAX_MODE; docker compose up -d siem-soar
```

#### Les actions du lab

| Action (`type`) | Effet sur `victim-linux` | Retour arrière |
|---|---|---|
| `block_ip` | L'IP est ajoutée au set `blocklist4` du firewall, **avec une expiration** (`duration`, 1 h par défaut, entre 1 min et 7 jours) | L'IP est retirée du set |
| `disable_account` | Compte local : verrouillé (`usermod -L`), et ses sessions sont fermées. Compte de l'**annuaire simulé** (`administrator`, `bob`, `svc-backup2`, `dev-alice`) : marqué désactivé, comme dans un AD | Compte réactivé |
| `isolate_host` | **Quarantaine nftables** : tout le trafic est coupé, sessions établies comprises, **sauf** le canal de gestion (le SOAR, pour lever l'isolement) et l'envoi des logs vers Vector | Table de quarantaine supprimée |

**Ce que l'agent refuse, même avec le bon jeton** : bloquer l'IP de Vector, du SOAR ou de `127.0.0.1` ; désactiver `root` ; recevoir un ordre d'une autre adresse que celle de `siem-soar`. Les cibles (IP, nom de compte) sont validées par le SOAR, puis une seconde fois par l'agent, et les commandes sont lancées **sans shell** : une alerte forgée ne peut pas injecter de commande. Chaque action est inscrite dans le syslog de la victime, donc dans le SIEM.

#### Valider une action

Chaque personne a **son compte** (lot 4) : la décision est signée par l'identité authentifiée et inscrite dans un **journal d'audit chaîné**. Détails : [docs/SOAR.md](SOAR.md).

Créer un compte, depuis le dossier `engine` (mot de passe demandé sans écho, jeton d'API affiché une seule fois) :

```powershell
cargo run -q -p siemctl -- user add alice --role responder
```

- **Dans le navigateur** : http://localhost:9104 (siem-api, section « Actions de réponse »), page de connexion, puis boutons *Approuver*, *Refuser* ou *Retour arrière* selon le statut et le rôle. Un `viewer` voit les actions sans pouvoir décider.
- **En ligne de commande**, avec le jeton personnel :

```powershell
$env:SIEM_API_TOKEN = '<jeton>'; cargo run -q -p siemctl -- soar list --status pending_approval
```

```powershell
cargo run -q -p siemctl -- soar approve <id>
```

Les autres sous-commandes sont `show <id>` (l'action et son historique), `reject <id>` et `rollback <id>`.

**Isolement d'un hôte (quatre yeux)** : `isolate_host` exige les approbations de **deux personnes distinctes** ; la première laisse l'action en attente (« 1/2 »), et la même personne ne peut pas approuver deux fois.

**Journal d'audit** : connexions, refus et décisions, dans l'index `siem-audit`, chaînés par SHA-256. Vérification :

```powershell
cargo run -q -p siemctl -- audit verify
```

**Le journal** est l'index OpenSearch `siem-soar-actions` : un document par action, avec son historique complet (proposée, approuvée par…, exécutée, défaite). C'est la source de vérité : une action en attente survit au redémarrage du service. L'identifiant d'une action dérive du playbook et de l'alerte : une alerte livrée deux fois par NATS ne propose pas deux fois la même action.

**Vérification de bout en bout** : `./scripts/check_phase6.ps1`. Le script vérifie d'abord le `dry-run`, puis passe **temporairement** en `approval`. Il lance un vrai bruteforce avec hydra et approuve le blocage et la désactivation proposés. Il constate leurs effets (port SSH filtré, compte verrouillé), puis les défait. Il fait ensuite de même avec l'isolement d'hôte, en vérifiant que les logs arrivent toujours pendant la quarantaine. Il revient enfin en `dry-run` et contrôle que **rien ne reste appliqué**. Il faut **15 minutes entre deux exécutions**, le délai de silence des corrélations de bruteforce.

### Ajouter un playbook

1. **Écrire le playbook** dans `playbooks/<id>.yml` :

```yaml
id: block-bruteforce-source            # unique ; sert à calculer l'identifiant des actions
name: Bloquer l'IP source d'un bruteforce
description: ...
enabled: true
mode: approval                         # dry-run | approval | auto (plafonné par SOAR_MAX_MODE)
trigger:
  rules:                               # name: ou id: de règles Sigma ou de corrélations
    - bruteforce_auth
    - bruteforce_then_success
  min_level: medium                    # facultatif
  conditions:                          # facultatif : champ de l'alerte -> valeurs acceptées
    host.name: [victim-linux]
actions:
  - type: block_ip                     # block_ip | disable_account | isolate_host
    agent: victim-linux                # un agent déclaré dans SOAR_AGENTS
    target_field: source.ip            # champ de l'alerte qui donne la cible
    duration: 1h                       # block_ip seulement : s, m, h ou d
```

   Un champ inconnu (une faute de frappe comme `targetfield`) est **refusé**, ainsi qu'une règle ou un agent qui n'existe pas. `isolate_host` vise toujours l'hôte de l'alerte (`host.name`), qui doit être celui de l'agent.
2. **Recharger le SOAR** : `docker compose restart siem-soar`. Les logs listent chaque playbook avec son mode effectif :

```powershell
docker compose logs siem-soar | Select-String 'playbook chargé'
```

3. **Le tester en `dry-run`** : déclencher l'alerte, puis lire `cargo run -q -p siemctl -- soar list`. L'action apparaît avec le statut `simulated`. Si la cible est invalide (champ absent de l'alerte), l'action apparaît en `failed` avec la raison.

Une **nouvelle sorte d'action** demande deux modifications : l'agent (`engine/crates/lab-agent`, une route et sa commande inverse) et `ActionKind` dans `siem-soar`.

