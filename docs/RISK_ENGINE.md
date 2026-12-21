# Score de risque et risque cumulé par entité (lot 8)

Deux niveaux, tous deux **expliqués** dans l'alerte :

1. **Score de risque d'une alerte** (`event.risk_score`, 0 à 100), depuis la phase 4 : base selon le niveau de la règle, plus des bonus (threat intel, corrélation, actif critique). Chaque terme est écrit dans `siem.risk_factors`.
2. **Risque cumulé par entité** (Risk-Based Alerting, lot 8) : plusieurs alertes modérées sur la même entité finissent par produire une alerte forte, même si aucune règle n'est assez grave à elle seule.

Configuration : `rules/attack/risk.yml` (relu au démarrage du moteur).

## 1. Score d'une alerte

| Terme | Valeur (risk.yml) |
|---|---|
| Niveau `informational` / `low` / `medium` / `high` / `critical` | 10 / 25 / 50 / 75 / 90 |
| Une IP de l'alerte est connue comme malveillante | +15 |
| Alerte de corrélation (plusieurs événements concordants) | +10 |
| Actif critique (hôte ou compte listé) | +10 |

Plafonné à 100. Exemple de `siem.risk_factors` : `niveau high : +75`, `corrélation de plusieurs événements : +10`, `actif critique (victim-linux) : +10`.

## 2. Risque cumulé par entité

```mermaid
flowchart LR
  A[Alerte<br/>risk_score] --> E{Entités<br/>host.name, user.name, source.ip}
  E --> R[Risque de l'entité<br/>× 0,5 par demi-vie<br/>+ risk_score]
  R --> C{Seuil franchi ?<br/>et ≥ N règles distinctes<br/>et hors silence}
  C -->|oui| RBA[Alerte RBA high<br/>contributions listées]
  C -->|non| W[Attente]
  RBA --> S[Silence de l'entité]
```

| Paramètre (`rba:`) | Valeur livrée | Rôle |
|---|---|---|
| `threshold` | 120 | Risque cumulé qui déclenche l'alerte |
| `half_life_minutes` | 120 | Le risque d'une entité est divisé par deux toutes les 2 h (temps des événements) |
| `min_distinct_rules` | 2 | Contributions récentes d'au moins 2 règles **différentes** (3 au lot 8 ; ramené à 2 au lot 10, quand les échecs SSH isolés ont cessé d'alerter) |
| `silence_minutes` | 60 | Pas de nouvelle alerte RBA pour l'entité pendant 1 h |
| `entities` | `host.name`, `user.name`, `source.ip` | Entités suivies |

**Pourquoi la diversité des règles.** Au lot 8, cinq échecs SSH rapportaient 5 × 25 = 125 points, au-dessus du seuil, alors qu'il s'agit d'un seul signal répété, déjà couvert par la corrélation « bruteforce ». La condition de diversité réserve l'alerte RBA à une **combinaison** de signaux. Depuis le lot 10, les échecs isolés n'alertent plus (ils alimentent le pic d'échecs par serveur) : deux règles distinctes suffisent, et un bruteforce réussi (« bruteforce » 60 + « connexion réussie après bruteforce » 95) déclenche l'alerte RBA, pas un bruteforce qui échoue.

**L'alerte RBA** (`rule.id` = `5b1d0f4e-7c2a-4e8b-9a61-52b3a0e1c0de`, `rule.ruleset` = `rba`, niveau `high`) porte dans `siem.correlation` l'entité, le risque cumulé et la liste des règles contributrices ; sa description détaille chaque contribution (« Échec d'authentification SSH (+25) ; ... »). Une alerte RBA ne nourrit jamais le risque. Comme toute alerte grave, elle est regroupée en incident par `siem-api` (lot 7).

**Persistance** : le risque des entités fait partie de l'instantané du moteur (NATS KV, [CORRELATION_ENGINE.md](CORRELATION_ENGINE.md)) ; les entités dont le risque est retombé sous 1 sont oubliées.

Vérifié sur le lab (`check_engine.ps1`) : bruteforce SSH puis connexion réussie depuis l'attaquant → « Risque cumulé élevé pour host.name victim-linux » (3 règles contributrices). Un même signal répété, seul, ne déclenche pas, même au-dessus du seuil (test unitaire `a_repeated_weak_signal_alone_does_not_fire`).

## 3. Réglage

- **Trop d'alertes RBA** : relever `threshold` ou `min_distinct_rules`, raccourcir `half_life_minutes`, ou retirer une entité trop « bruyante » (une passerelle NAT en `source.ip`).
- **Pas assez** : abaisser `threshold`. Les seuils livrés sont des valeurs de départ pour le lab, pas des valeurs mesurées : les mesures de précision et de rappel viennent au lot 9 ([BENCHMARKS.md](BENCHMARKS.md)).

## 3 bis. Criticité des actifs dans le tri (lot 13b)

Au moment du **tri**, `siem-api` pondère la priorité des alertes ouvertes par la criticité de l'actif visé, lue dans l'inventaire `config/assets/assets.yml` (Detection-as-Code : nom, criticité, responsable, noms d'hôte avec joker `*`) : `low` × 0,8, `medium` × 1, `high` × 1,25, `critical` × 1,5 ; un hôte absent garde × 1 et est signalé « non inventorié ». Le score de risque d'une alerte (§1) n'est pas modifié. `GET /api/assets` liste l'inventaire et les alertes ouvertes par actif ; voir [API.md](API.md) §5 sexies.

La liste `critical_assets.hosts` de `rules/attack/risk.yml` (bonus +10 à la détection) et l'inventaire sont deux fichiers : un test vérifie que chaque hôte critique pour le moteur est inventorié en `critical`. Un actif critique pèse donc deux fois (bonus de risque, puis × 1,5 au tri) ; l'unification est notée DEBT-31.

## 4. Limites

- Pas de pondération par type d’entité ; la criticité graduée des actifs ne sert qu’au tri (§3 bis), pas au score de risque (DEBT-31).
- Les contributions gardées par entité sont limitées aux 20 plus récentes (explication de l'alerte).
