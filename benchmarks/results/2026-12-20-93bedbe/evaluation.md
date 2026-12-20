| Mesure | Valeur |
|---|---|
| Graine | 42 |
| Cas de détection étiquetés | 69 |
| Scénarios (corrélation et statistiques) | 15 |
| Événements bénins synthétiques | 5000 |
| Alertes sur le bruit bénin | 0 (0.00 pour 1 000 événements) |
| Précision globale | 100.0 % |
| Rappel global | 100.0 % |
| Débit du détecteur seul (1 cœur) | 86800 événements/s |

| Règle | VP | FP | FN | Précision | Rappel |
|---|---|---|---|---|---|
| Scanner de vulnérabilités web (User-Agent caractéristique) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Authentification réussie (toutes sources) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Connexion réussie après un bruteforce (compte probablement compromis) | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Bruteforce d'authentification (échecs répétés depuis une même source) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Scan de ports (nombreux ports distincts refusés pour une même source) | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Désactivation ou suppression de la journalisation AWS CloudTrail | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Fichier ou processus dont l'empreinte est malveillante connue | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Pic d'échecs d'authentification sur un compte | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Démarrage de processus (toutes sources) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Pic d'échecs SSH sur un serveur | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Téléchargement exécuté directement par un shell | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Connexion refusée par le firewall | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Échec d'authentification SSH | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Connexion d'un compte depuis une adresse jamais vue | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Connexion réussie depuis une adresse IP malveillante connue | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Scan réseau détecté par l'IDS | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Lecture du fichier des empreintes de mots de passe | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Résolution ou accès à un domaine malveillant connu | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Exécutable jamais lancé sur cet hôte | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Création d'un compte utilisateur Windows / Active Directory | 1 | 0 | 0 | 100.0 % | 100.0 % |
| Échec d'authentification (toutes sources) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Règle de boîte aux lettres transférant le courrier (Microsoft 365) | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Connexion sortante vers une adresse IP malveillante connue | 2 | 0 | 0 | 100.0 % | 100.0 % |
| PowerShell lancé avec une commande encodée en Base64 | 2 | 0 | 0 | 100.0 % | 100.0 % |
| Vidage de la mémoire de LSASS via comsvcs.dll MiniDump | 2 | 0 | 0 | 100.0 % | 100.0 % |
