# Échantillons de rejeu

Petits jeux d'événements **versionnés**, déterministes, utilisés par les scénarios
d'attaque (`scripts/`) et rejoués avec `siemctl replay`.

| Fichier | Format | Contenu |
|---|---|---|
| `windows/powershell_encoded.json` | NDJSON « NXLog » | PowerShell lancé avec `-Enc` (Sysmon 1), bloc de script 4104, connexion sortante (Sysmon 3) |
| `windows/ad_account_created.json` | NDJSON « NXLog » | Création d'un compte AD (4720), activation (4722), ajout au groupe Administrators (4732) |
| `windows/logon_bruteforce.json` | NDJSON « NXLog » | 6 échecs d'ouverture de session (4625) puis un succès (4624) depuis la même IP |
| `cloudtrail/disable_logging.json` | Export CloudTrail `{"Records": [...]}` | Échec puis succès de connexion console, `StopLogging`, création d'un utilisateur IAM administrateur, `DeleteTrail` |
| `m365/inbox_forwarding.json` | Tableau JSON (Unified Audit Log) | Échecs puis succès de connexion, règle de boîte aux lettres qui transfère le courrier à l'extérieur, plus une règle légitime (cas négatif) |

**Ces échantillons sont synthétiques** : formats et noms de champs réels, mais
événements écrits pour le lab. Toutes les adresses IP sont des adresses de
documentation (RFC 5737 : `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
et les domaines sont en `.example` : aucune vraie machine n'est concernée.

Pour des données **réelles** enregistrées sur un vrai lab Windows, voir
`scripts/fetch_datasets.ps1` (OTRF Security-Datasets, licence MIT).
