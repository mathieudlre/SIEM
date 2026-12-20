"""Agrégats horaires par compte et vecteurs de caractéristiques.

Une ligne = (compte, heure) avec une activité d'authentification. Dimensions :

- ``success``   : connexions réussies dans l'heure
- ``failure``   : échecs de connexion dans l'heure
- ``src_ips``   : adresses sources distinctes
- ``hosts``     : hôtes distincts
- ``hour_rarity`` : rareté de cette heure dans l'historique du compte
  (1 - part de son activité habituelle à cette heure ; 0,5 pour un compte
  sans historique)

Toutes sont « plus c'est grand, plus c'est inhabituel » : l'explication par
queue droite (voir model.py) a alors un sens direct.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

FEATURES = ["success", "failure", "src_ips", "hosts", "hour_rarity"]

FEATURE_LABELS = {
    "success": "connexions réussies",
    "failure": "échecs de connexion",
    "src_ips": "adresses sources distinctes",
    "hosts": "hôtes distincts",
    "hour_rarity": "rareté de l'heure",
}


@dataclass
class HourAggregate:
    user: str
    hour: datetime  # début de l'heure, UTC
    success: int = 0
    failure: int = 0
    src_ips: int = 0
    hosts: int = 0
    label: int = 0  # 1 = anomalie injectée (évaluation seulement)
    kind: str = ""  # type d'anomalie injectée (évaluation)
    extra: dict = field(default_factory=dict)

    @property
    def events(self) -> int:
        return self.success + self.failure


def hour_profiles(rows: list[HourAggregate]) -> dict[str, list[float]]:
    """Part de l'activité de chaque compte par heure du jour (0-23)."""
    counts: dict[str, list[float]] = {}
    for r in rows:
        c = counts.setdefault(r.user, [0.0] * 24)
        c[r.hour.hour] += r.events
    profiles = {}
    for user, c in counts.items():
        total = sum(c)
        profiles[user] = [x / total if total else 0.0 for x in c]
    return profiles


def vectors(rows: list[HourAggregate], profiles: dict[str, list[float]]) -> list[list[float]]:
    out = []
    for r in rows:
        p = profiles.get(r.user)
        rarity = 0.5 if p is None else 1.0 - p[r.hour.hour]
        out.append([float(r.success), float(r.failure), float(r.src_ips), float(r.hosts), rarity])
    return out


def from_opensearch(response: dict) -> list[HourAggregate]:
    """Agrégation OpenSearch (date_histogram horaire > terms user.name > sous-agrégats)."""
    rows = []
    for hb in response.get("aggregations", {}).get("hours", {}).get("buckets", []):
        hour = datetime.fromtimestamp(hb["key"] / 1000, tz=timezone.utc)
        for ub in hb.get("users", {}).get("buckets", []):
            rows.append(
                HourAggregate(
                    user=str(ub["key"]),
                    hour=hour,
                    success=int(ub.get("success", {}).get("doc_count", 0)),
                    failure=int(ub.get("failure", {}).get("doc_count", 0)),
                    src_ips=int(ub.get("src_ips", {}).get("value", 0)),
                    hosts=int(ub.get("hosts", {}).get("value", 0)),
                )
            )
    return rows


def aggregation_query(start: datetime, end: datetime, max_users: int = 500) -> dict:
    """Requête bornée : authentifications, [start, end[, top `max_users` comptes par heure."""
    return {
        "size": 0,
        "timeout": "20s",
        "query": {
            "bool": {
                "filter": [
                    {"term": {"event.category": "authentication"}},
                    {"exists": {"field": "user.name"}},
                    {"range": {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}},
                ]
            }
        },
        "aggs": {
            "hours": {
                "date_histogram": {"field": "@timestamp", "fixed_interval": "1h", "min_doc_count": 1},
                "aggs": {
                    "users": {
                        "terms": {"field": "user.name", "size": max_users},
                        "aggs": {
                            "success": {"filter": {"term": {"event.outcome": "success"}}},
                            "failure": {"filter": {"term": {"event.outcome": "failure"}}},
                            "src_ips": {"cardinality": {"field": "source.ip"}},
                            "hosts": {"cardinality": {"field": "host.name"}},
                        },
                    }
                },
            }
        },
    }
