"""Modèle UEBA non supervisé, versionné et expliqué.

- Modèles : ECOD (PyOD, par défaut : sans hyperparamètre, rapide, explicable)
  ou Isolation Forest (scikit-learn), au choix (``UEBA_MODEL``).
- Seuil : quantile ``1 - contamination`` des scores sur la période
  d'apprentissage (par défaut 99,5 %) ; une heure n'est jugée que si elle
  compte au moins ``min_events`` événements (une heure presque vide n'est pas
  un comportement).
- Explication : pour chaque dimension, probabilité de queue droite empirique
  p = (nombre de valeurs d'apprentissage >= x + 1) / (n + 1) ; contribution
  = -log(p), normalisée. C'est le principe d'ECOD, appliqué ici pour dire
  QUELLE dimension rend l'heure inhabituelle, et de combien par rapport à
  l'habitude (médiane, 95e centile).
- Versionnement : version = horodatage + empreinte des données et des
  paramètres ; le modèle et ses métadonnées (dont les métriques) sont écrits
  ensemble dans ``models/<version>.joblib`` et ``.json``.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np

from .features import FEATURE_LABELS, FEATURES

DEFAULT_CONTAMINATION = 0.005


@dataclass
class Scored:
    index: int
    score: float
    anomalous: bool
    contributions: dict[str, float]
    typical: dict[str, dict[str, float]]


class UebaModel:
    def __init__(self, kind: str = "ecod", contamination: float = DEFAULT_CONTAMINATION, min_events: int = 3, seed: int = 42):
        if kind not in ("ecod", "iforest"):
            raise ValueError(f"modèle inconnu : {kind} (ecod, iforest)")
        if not 0 < contamination < 0.5:
            raise ValueError("contamination entre 0 et 0,5")
        self.kind = kind
        self.contamination = contamination
        self.min_events = min_events
        self.seed = seed
        self.estimator = None
        self.train: np.ndarray | None = None
        self.threshold: float = math.inf
        self.version: str = ""
        self.trained_at: str = ""
        self.metrics: dict = {}

    def _new_estimator(self):
        if self.kind == "ecod":
            from pyod.models.ecod import ECOD

            return ECOD(contamination=self.contamination)
        from sklearn.ensemble import IsolationForest

        return IsolationForest(n_estimators=200, contamination=self.contamination, random_state=self.seed)

    def _raw_scores(self, x: np.ndarray) -> np.ndarray:
        if self.kind == "ecod":
            return np.asarray(self.estimator.decision_function(x), dtype=float)
        # IsolationForest : score_samples élevé = normal ; on inverse
        return -np.asarray(self.estimator.score_samples(x), dtype=float)

    def fit(self, x: list[list[float]]) -> "UebaModel":
        if len(x) < 30:
            raise ValueError(f"pas assez de données pour apprendre ({len(x)} heures actives, 30 au moins)")
        arr = np.asarray(x, dtype=float)
        self.estimator = self._new_estimator()
        self.estimator.fit(arr)
        self.train = arr
        scores = self._raw_scores(arr)
        self.threshold = float(np.quantile(scores, 1 - self.contamination))
        digest = hashlib.sha256(arr.tobytes() + f"{self.kind}|{self.contamination}|{self.min_events}".encode()).hexdigest()[:12]
        now = datetime.now(timezone.utc)
        self.trained_at = now.isoformat()
        self.version = f"{self.kind}-{now.strftime('%Y%m%dT%H%M%SZ')}-{digest}"
        return self

    def explain(self, row: np.ndarray) -> tuple[dict[str, float], dict[str, dict[str, float]]]:
        """Contribution de chaque dimension : -log(queue droite empirique) plus
        l'écart au-delà du 95e centile en écarts interquartiles. Le second terme
        départage deux dimensions toutes deux hors de l'historique (16 hôtes au
        lieu de 3 pèse plus que 14 connexions au lieu de 6)."""
        assert self.train is not None
        n = len(self.train)
        raw = {}
        typical = {}
        for d, name in enumerate(FEATURES):
            col = self.train[:, d]
            p = (np.sum(col >= row[d]) + 1) / (n + 1)
            q1, med, q3, p95 = np.quantile(col, [0.25, 0.5, 0.75, 0.95])
            spread = max(float(q3 - q1), 1.0)
            raw[name] = -math.log(p) + max(0.0, float(row[d] - p95) / spread)
            typical[name] = {"median": float(med), "p95": float(p95)}
        total = sum(raw.values()) or 1.0
        return {k: round(v / total, 3) for k, v in raw.items()}, typical

    def score(self, x: list[list[float]], events: list[int]) -> list[Scored]:
        if self.estimator is None:
            raise RuntimeError("modèle non entraîné")
        if not x:
            return []
        arr = np.asarray(x, dtype=float)
        scores = self._raw_scores(arr)
        out = []
        for i, (row, s) in enumerate(zip(arr, scores)):
            contrib, typical = self.explain(row)
            out.append(
                Scored(
                    index=i,
                    score=float(s),
                    anomalous=bool(s > self.threshold and events[i] >= self.min_events),
                    contributions=contrib,
                    typical=typical,
                )
            )
        return out

    def metadata(self) -> dict:
        return {
            "version": self.version,
            "kind": self.kind,
            "trained_at": self.trained_at,
            "contamination": self.contamination,
            "min_events": self.min_events,
            "threshold": self.threshold,
            "training_rows": 0 if self.train is None else int(len(self.train)),
            "features": FEATURES,
            "metrics": self.metrics,
        }

    def save(self, directory: Path, keep: int = 10) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{self.version}.joblib"
        joblib.dump({"estimator": self.estimator, "train": self.train, "meta": self.metadata()}, path)
        (directory / f"{self.version}.json").write_text(json.dumps(self.metadata(), indent=2, ensure_ascii=False), encoding="utf-8")
        # rétention : les `keep` plus récents
        models = sorted(directory.glob("*.joblib"))
        for old in models[:-keep]:
            old.unlink(missing_ok=True)
            old.with_suffix(".json").unlink(missing_ok=True)
        return path

    @classmethod
    def load(cls, path: Path) -> "UebaModel":
        data = joblib.load(path)
        meta = data["meta"]
        m = cls(kind=meta["kind"], contamination=meta["contamination"], min_events=meta["min_events"])
        m.estimator = data["estimator"]
        m.train = data["train"]
        m.threshold = meta["threshold"]
        m.version = meta["version"]
        m.trained_at = meta["trained_at"]
        m.metrics = meta.get("metrics", {})
        return m


def describe(user: str, start: datetime, values: dict[str, float], scored: Scored) -> str:
    """Phrase lisible : les deux dimensions qui contribuent le plus, avec l'habitude."""
    top = sorted(scored.contributions.items(), key=lambda kv: -kv[1])[:2]
    parts = []
    for name, _ in top:
        t = scored.typical[name]
        if name == "hour_rarity":
            parts.append(f"activité à {start.hour:02d} h, heure inhabituelle pour ce compte")
        else:
            parts.append(f"{int(values[name])} {FEATURE_LABELS[name]} (habituel : {t['median']:g}, 95 % ≤ {t['p95']:g})")
    return f"Comportement inhabituel du compte {user} entre {start:%H:%M} et {(start.hour + 1) % 24:02d}:00 UTC : " + " ; ".join(parts)
