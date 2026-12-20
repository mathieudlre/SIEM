# Couverture MITRE ATT&CK

> Fichier **généré** par `siemctl coverage --markdown ../docs/COVERAGE.md` (dossier `engine`). Ne pas modifier à la main.

ATT&CK Enterprise **20.1** : **18 techniques couvertes** sur 706 (2.5 %), par **20 règles** (20 experimental). Une technique est couverte si au moins une règle active (ni `deprecated` ni `unsupported`) porte son tag. C'est un **inventaire**, pas une mesure de qualité : voir [BENCHMARKS.md](BENCHMARKS.md).

Couche [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) : [coverage/attack-navigator-layer.json](coverage/attack-navigator-layer.json) (« Open Existing Layer » → « Upload from local »).

## Par tactique

| Tactique | Techniques couvertes |
|---|---|
| Initial Access (TA0001) | 1 / 22 |
| Execution (TA0002) | 3 / 66 |
| Persistence (TA0003) | 3 / 113 |
| Privilege Escalation (TA0004) | 1 / 96 |
| Stealth (TA0005) | 2 / 151 |
| Credential Access (TA0006) | 4 / 68 |
| Discovery (TA0007) | 1 / 49 |
| Lateral Movement (TA0008) | 0 / 23 |
| Collection (TA0009) | 1 / 41 |
| Exfiltration (TA0010) | 0 / 20 |
| Command and Control (TA0011) | 3 / 45 |
| Impact (TA0040) | 0 / 33 |
| Resource Development (TA0042) | 0 / 51 |
| Reconnaissance (TA0043) | 1 / 46 |
| Defense Impairment (TA0112) | 1 / 57 |

## Par technique

| Technique | Nom | Tactiques | Règles |
|---|---|---|---|
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | LSASS Memory | credential-access | Vidage de la mémoire de LSASS via comsvcs.dll MiniDump |
| [T1003.008](https://attack.mitre.org/techniques/T1003/008/) | /etc/passwd and /etc/shadow | credential-access | Lecture du fichier des empreintes de mots de passe |
| [T1027.010](https://attack.mitre.org/techniques/T1027/010/) | Command Obfuscation | stealth | PowerShell lancé avec une commande encodée en Base64 |
| [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery | discovery | Scan de ports (nombreux ports distincts refusés pour une même source) ; Connexion refusée par le firewall ; Scan réseau détecté par l'IDS |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | execution | PowerShell lancé avec une commande encodée en Base64 |
| [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | Unix Shell | execution | Téléchargement exécuté directement par un shell |
| [T1071](https://attack.mitre.org/techniques/T1071/) | Application Layer Protocol | command-and-control | Connexion sortante vers une adresse IP malveillante connue |
| [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | DNS | command-and-control | Résolution ou accès à un domaine malveillant connu |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | stealth, persistence, privilege-escalation, initial-access | Connexion réussie après un bruteforce (compte probablement compromis) ; Authentification réussie (toutes sources) ; Connexion réussie depuis une adresse IP malveillante connue |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | command-and-control | Téléchargement exécuté directement par un shell |
| [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force | credential-access | Bruteforce d'authentification (échecs répétés depuis une même source) ; Connexion réussie après un bruteforce (compte probablement compromis) ; Échec d'authentification (toutes sources) |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing | credential-access | Échec d'authentification SSH |
| [T1114.003](https://attack.mitre.org/techniques/T1114/003/) | Email Forwarding Rule | collection | Règle de boîte aux lettres transférant le courrier (Microsoft 365) |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Local Account | persistence | Création d'un compte utilisateur Windows / Active Directory |
| [T1136.002](https://attack.mitre.org/techniques/T1136/002/) | Domain Account | persistence | Création d'un compte utilisateur Windows / Active Directory |
| [T1204](https://attack.mitre.org/techniques/T1204/) | User Execution | execution | Fichier ou processus dont l'empreinte est malveillante connue |
| [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Vulnerability Scanning | reconnaissance | Scanner de vulnérabilités web (User-Agent caractéristique) |
| [T1685.002](https://attack.mitre.org/techniques/T1685/002/) | Disable or Modify Cloud Log | defense-impairment | Désactivation ou suppression de la journalisation AWS CloudTrail |

## Règles

| Règle | Type | Niveau | Statut | Techniques | Fichier |
|---|---|---|---|---|---|
| Désactivation ou suppression de la journalisation AWS CloudTrail | detection | high | experimental | T1685.002 | `cloud/aws_cloudtrail_disable_logging.yml` |
| Règle de boîte aux lettres transférant le courrier (Microsoft 365) | detection | high | experimental | T1114.003 | `cloud/m365_inbox_forwarding_rule.yml` |
| Bruteforce d'authentification (échecs répétés depuis une même source) | correlation | medium | experimental | T1110 | `correlation/corr_bruteforce_auth.yml` |
| Connexion réussie après un bruteforce (compte probablement compromis) | correlation | high | experimental | T1078, T1110 | `correlation/corr_bruteforce_then_success.yml` |
| Scan de ports (nombreux ports distincts refusés pour une même source) | correlation | medium | experimental | T1046 | `correlation/corr_port_scan.yml` |
| Échec d'authentification (toutes sources) | detection | informational | experimental | T1110 | `generic/auth_failure_any.yml` |
| Authentification réussie (toutes sources) | detection | informational | experimental | T1078 | `generic/auth_success_any.yml` |
| Connexion refusée par le firewall | detection | informational | experimental | T1046 | `generic/firewall_connection_denied.yml` |
| Connexion réussie depuis une adresse IP malveillante connue | detection | high | experimental | T1078 | `intel/ti_auth_success_from_malicious_ip.yml` |
| Résolution ou accès à un domaine malveillant connu | detection | high | experimental | T1071.004 | `intel/ti_malicious_domain.yml` |
| Fichier ou processus dont l'empreinte est malveillante connue | detection | high | experimental | T1204 | `intel/ti_malicious_file_hash.yml` |
| Connexion sortante vers une adresse IP malveillante connue | detection | high | experimental | T1071 | `intel/ti_outbound_to_malicious_ip.yml` |
| Téléchargement exécuté directement par un shell | detection | high | experimental | T1059.004, T1105 | `linux/lnx_download_pipe_shell.yml` |
| Lecture du fichier des empreintes de mots de passe | detection | high | experimental | T1003.008 | `linux/lnx_shadow_file_read.yml` |
| Échec d'authentification SSH | detection | low | experimental | T1110.001 | `linux/lnx_ssh_auth_failure.yml` |
| Scan réseau détecté par l'IDS | detection | medium | experimental | T1046 | `network/net_ids_scan_alert.yml` |
| Scanner de vulnérabilités web (User-Agent caractéristique) | detection | medium | experimental | T1595.002 | `web/web_scanner_user_agent.yml` |
| Vidage de la mémoire de LSASS via comsvcs.dll MiniDump | detection | high | experimental | T1003.001 | `windows/win_lsass_dump_comsvcs.yml` |
| PowerShell lancé avec une commande encodée en Base64 | detection | high | experimental | T1027.010, T1059.001 | `windows/win_powershell_encoded_command.yml` |
| Création d'un compte utilisateur Windows / Active Directory | detection | medium | experimental | T1136.001, T1136.002 | `windows/win_user_account_created.yml` |
