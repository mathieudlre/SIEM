# Résultats de mesure — 2026-12-20, commit f1f3e8f

Protocole : [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md). Données synthétiques uniquement. Graine : 42.

## Environnement

| | |
|---|---|
| Processeur | AMD Ryzen 9 7940HS w/ Radeon 780M Graphics (16 cœurs logiques) |
| RAM de l'hôte / de la VM Docker | 31.3 Go / 15.3 Go (16 processeurs) |
| Disque | SSD |
| Docker / Compose | 29.10.1 / 5.8.1 |
| Règles chargées | 20 |

## Qualité de détection (hors ligne, reproductible)

| Mesure | Valeur |
|---|---|
| Graine | 42 |
| Cas de détection étiquetés | 65 |
| Scénarios de corrélation | 7 |
| Événements bénins synthétiques | 5000 |
| Alertes sur le bruit bénin | 55 (11.00 pour 1 000 événements) |
| Précision globale | 39.6 % |
| Rappel global | 100.0 % |
| Débit du détecteur seul (1 cœur) | 121568 événements/s |

| Règle | VP | FP | FN | Précision | Rappel |
|---|---|---|---|---|---|
| Scanner de vulnérabilités web (User-Agent caractéristique) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Authentification réussie (toutes sources) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Connexion réussie après un bruteforce (compte probablement compromis) | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Bruteforce d'authentification (échecs répétés depuis une même source) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Scan de ports (nombreux ports distincts refusés pour une même source) | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Désactivation ou suppression de la journalisation AWS CloudTrail | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Fichier ou processus dont l'empreinte est malveillante connue | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Téléchargement exécuté directement par un shell | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Connexion refusée par le firewall | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Échec d'authentification SSH | 2 | 55 | 0 | 3.5 % | 100.0 % |
| Connexion réussie depuis une adresse IP malveillante connue | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Scan réseau détecté par l'IDS | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Lecture du fichier des empreintes de mots de passe | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Résolution ou accès à un domaine malveillant connu | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Création d'un compte utilisateur Windows / Active Directory | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Échec d'authentification (toutes sources) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Règle de boîte aux lettres transférant le courrier (Microsoft 365) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Connexion sortante vers une adresse IP malveillante connue | 2 | 0 | 0 | 100.0 % | 100.0 % |
| PowerShell lancé avec une commande encodée en Base64 | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Vidage de la mémoire de LSASS via comsvcs.dll MiniDump | 2 | 0 | 0 | 100.0 % | 100.0 % |

Alertes sur le bruit de fond bénin, par règle : Échec d'authentification SSH (55)

## Charge réelle (Vector → NATS → moteur → OpenSearch)

| Palier (év./s) | Envoyés | Indexés | Perte | Débit moteur (év./s) | Retard max du consommateur | Rafales détectées | Latence de détection p50 / p95 | CPU moyen moteur / Vector / OpenSearch | Mémoire max moteur / OpenSearch |
|---|---|---|---|---|---|---|---|---|---|
| 50 | 3018 | 3018 | 0 % | 33.9 | 2 | 3 / 3 | 0.03 s / 0.086 s | 1.4 % / 4.6 % / 17.9 % | 7 Mio / 2793 Mio |
| 200 | 12018 | 12018 | 0 % | 165.3 | 0 | 3 / 3 | 0.094 s / 0.096 s | 6.4 % / 10.8 % / 6 % | 9 Mio / 2769 Mio |
| 400 | 24018 | 24018 | 0 % | 324.1 | 2 | 3 / 3 | 0.17 s / 0.173 s | 10.5 % / 22.1 % / 12.1 % | 9 Mio / 2771 Mio |

## Lecture et limites

- Un seul passage par palier (60 s), et non trois comme le prévoit le protocole complet : ce sont des **premiers résultats**, à répéter avant d'en tirer une tendance.
- Le débit du moteur inclut le préchauffage et le vidage ; « débit moteur » proche du palier = le moteur suit la charge. Le palier maximal soutenable n'est pas cherché ici.
- La latence de détection est mesurée sur la même horloge (VM Docker) : `@timestamp` de l'alerte (heure de détection par le moteur) moins `event.ingested` de l'événement déclencheur (réception par Vector). Elle couvre Vector, NATS et le moteur (lots d'1 s au plus) ; elle n'inclut pas l'envoi depuis l'hôte. L'horloge de l'hôte Windows et celle de la VM diffèrent de quelques dizaines de millisecondes : `@timestamp` ne sert donc pas à cette mesure.
- Jeu synthétique : la précision et le rappel servent à détecter des **régressions**, pas à promettre une performance sur des données réelles.
