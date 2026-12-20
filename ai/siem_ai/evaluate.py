"""Évaluation reproductible de l'UEBA sur des données SYNTHÉTIQUES étiquetées.

Population : ``users`` comptes, ``days`` jours. Chaque compte a ses heures de
travail (jours ouvrés), une ou deux adresses habituelles et quelques hôtes ;
le nombre de connexions par heure suit une loi de Poisson. Les ``train_days``
premiers jours servent à l'apprentissage (supposés sains), les suivants au test,
où sont injectées des anomalies étiquetées :

- ``nuit``     : activité à 3 h, nombreuses connexions depuis plusieurs adresses ;
- ``spray``    : vague d'échecs de connexion sur un compte ;
- ``lateral``  : un compte qui touche beaucoup d'hôtes distincts ;
- ``discrete`` : légère hausse (2 adresses, 4 hôtes) : volontairement difficile.

Même graine = mêmes données = mêmes métriques.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from .features import HourAggregate, hour_profiles, vectors
from .model import UebaModel


def _poisson(rng: random.Random, lam: float) -> int:
    # Knuth : suffisant pour de petites moyennes
    limit, k, p = pow(2.718281828459045, -lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def synthetic(seed: int = 42, users: int = 40, days: int = 14, train_days: int = 10, anomalies: int = 24) -> tuple[list[HourAggregate], list[HourAggregate]]:
    rng = random.Random(seed)
    start = datetime(2026, 11, 2, tzinfo=timezone.utc)  # un lundi
    train, test = [], []
    profiles = []
    for u in range(users):
        begin = rng.choice([7, 8, 9])
        end = begin + rng.choice([8, 9, 10])
        profiles.append((f"user{u:02d}", begin, end, rng.choice([1, 1, 2]), rng.choice([1, 2, 3]), rng.uniform(1.0, 3.0)))
    for d in range(days):
        day = start + timedelta(days=d)
        weekend = day.weekday() >= 5
        for name, begin, end, n_ips, n_hosts, lam in profiles:
            for h in range(24):
                active = (not weekend and begin <= h < end) or rng.random() < 0.01
                if not active:
                    continue
                s = _poisson(rng, lam)
                f = 1 if rng.random() < 0.08 else 0
                if s + f == 0:
                    continue
                row = HourAggregate(
                    user=name,
                    hour=day + timedelta(hours=h),
                    success=s,
                    failure=f,
                    src_ips=min(n_ips, max(1, s)),
                    hosts=min(n_hosts, max(1, s)),
                )
                (train if d < train_days else test).append(row)
    kinds = ["nuit", "spray", "lateral", "discrete"]
    for i in range(anomalies):
        kind = kinds[i % len(kinds)]
        name = profiles[rng.randrange(users)][0]
        day = start + timedelta(days=rng.randrange(train_days, days))
        if kind == "nuit":
            row = HourAggregate(name, day + timedelta(hours=3), success=rng.randint(10, 20), failure=rng.randint(0, 2), src_ips=rng.randint(4, 8), hosts=rng.randint(3, 6))
        elif kind == "spray":
            row = HourAggregate(name, day + timedelta(hours=rng.randint(9, 16)), success=rng.randint(0, 2), failure=rng.randint(20, 40), src_ips=rng.randint(5, 15), hosts=1)
        elif kind == "lateral":
            row = HourAggregate(name, day + timedelta(hours=rng.randint(9, 16)), success=rng.randint(10, 18), failure=0, src_ips=1, hosts=rng.randint(10, 20))
        else:
            row = HourAggregate(name, day + timedelta(hours=rng.randint(9, 16)), success=rng.randint(3, 5), failure=0, src_ips=2, hosts=4)
        row.label, row.kind = 1, kind
        test.append(row)
    test.sort(key=lambda r: (r.hour, r.user))
    return train, test


def evaluate(seed: int = 42, kind: str = "ecod", contamination: float = 0.005) -> dict:
    train, test = synthetic(seed)
    profiles = hour_profiles(train)
    model = UebaModel(kind=kind, contamination=contamination).fit(vectors(train, profiles))
    scored = model.score(vectors(test, profiles), [r.events for r in test])
    tp = sum(1 for r, s in zip(test, scored) if s.anomalous and r.label)
    fp = sum(1 for r, s in zip(test, scored) if s.anomalous and not r.label)
    fn = sum(1 for r, s in zip(test, scored) if not s.anomalous and r.label)
    negatives = sum(1 for r in test if not r.label)
    by_kind: dict[str, dict[str, int]] = {}
    for r, s in zip(test, scored):
        if r.label:
            k = by_kind.setdefault(r.kind, {"injected": 0, "detected": 0})
            k["injected"] += 1
            k["detected"] += int(s.anomalous)
    # dimension principale des vrais positifs : l'explication doit pointer la bonne cause
    expected = {"nuit": {"hour_rarity", "src_ips", "success", "hosts"}, "spray": {"failure", "src_ips"}, "lateral": {"hosts", "success"}, "discrete": {"hosts", "src_ips", "success"}}
    explained = 0
    for r, s in zip(test, scored):
        if r.label and s.anomalous:
            top = max(s.contributions, key=s.contributions.get)
            explained += int(top in expected[r.kind])
    return {
        "seed": seed,
        "model": kind,
        "contamination": contamination,
        "train_hours": len(train),
        "test_hours": len(test),
        "injected": tp + fn,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "false_positive_rate": round(fp / negatives, 5) if negatives else None,
        "explained_top_dimension": round(explained / tp, 4) if tp else None,
        "by_kind": by_kind,
        "threshold": model.threshold,
    }


def markdown(results: list[dict]) -> str:
    lines = [
        "| Modèle | Heures (apprentissage / test) | Anomalies injectées | VP | FP | FN | Précision | Rappel | Taux de faux positifs | Explication correcte | Par type (détectées / injectées) |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    pct = lambda v: "—" if v is None else f"{100 * v:.1f} %"  # noqa: E731
    for r in results:
        kinds = ", ".join(f"{k} {v['detected']}/{v['injected']}" for k, v in sorted(r["by_kind"].items()))
        lines.append(
            f"| {r['model']} | {r['train_hours']} / {r['test_hours']} | {r['injected']} | {r['tp']} | {r['fp']} | {r['fn']} | {pct(r['precision'])} | {pct(r['recall'])} | {pct(r['false_positive_rate'])} | {pct(r['explained_top_dimension'])} | {kinds} |"
        )
    return "\n".join(lines)
