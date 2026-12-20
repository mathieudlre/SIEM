"""Tests de siem-ai (lot 11) : caractéristiques, modèle, explication, évaluation, événement."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from siem_ai.evaluate import evaluate, synthetic
from siem_ai.features import FEATURES, HourAggregate, from_opensearch, hour_profiles, vectors
from siem_ai.model import UebaModel
from siem_ai.publish import anomaly_event


def test_opensearch_aggregation_is_parsed():
    resp = {"aggregations": {"hours": {"buckets": [{"key": 1797724800000, "users": {"buckets": [
        {"key": "alice", "success": {"doc_count": 3}, "failure": {"doc_count": 1}, "src_ips": {"value": 2}, "hosts": {"value": 1}}]}}]}}}
    rows = from_opensearch(resp)
    assert len(rows) == 1
    r = rows[0]
    assert (r.user, r.success, r.failure, r.src_ips, r.hosts, r.events) == ("alice", 3, 1, 2, 1, 4)
    assert r.hour.tzinfo is not None


def test_hour_rarity_reflects_the_account_habits():
    day = datetime(2026, 12, 1, tzinfo=timezone.utc)
    rows = [HourAggregate("bob", day + timedelta(days=d, hours=10), success=2) for d in range(5)]
    p = hour_profiles(rows)
    usual, night = vectors([HourAggregate("bob", day + timedelta(hours=10), success=1), HourAggregate("bob", day + timedelta(hours=3), success=1)], p)
    assert usual[4] == pytest.approx(0.0)
    assert night[4] == pytest.approx(1.0)
    # compte inconnu : rareté neutre
    assert vectors([HourAggregate("x", day, success=1)], p)[0][4] == 0.5


@pytest.mark.parametrize("kind", ["ecod"])  # Isolation Forest sature hors de l'historique : comparé dans l'évaluation
def test_injected_anomaly_is_flagged_and_explained(kind):
    train, _ = synthetic(seed=7)
    p = hour_profiles(train)
    model = UebaModel(kind=kind).fit(vectors(train, p))
    lateral = HourAggregate("user01", datetime(2026, 11, 13, 11, tzinfo=timezone.utc), success=14, src_ips=1, hosts=16)
    normal = HourAggregate("user01", datetime(2026, 11, 13, 11, tzinfo=timezone.utc), success=2, src_ips=1, hosts=1)
    x = vectors([lateral, normal], p)
    s_lat, s_norm = model.score(x, [lateral.events, normal.events])
    assert s_lat.anomalous and not s_norm.anomalous
    assert max(s_lat.contributions, key=s_lat.contributions.get) == "hosts"
    assert abs(sum(s_lat.contributions.values()) - 1) < 0.01


def test_too_little_data_is_refused():
    with pytest.raises(ValueError):
        UebaModel().fit([[1, 0, 1, 1, 0.5]] * 10)


def test_saved_model_scores_identically(tmp_path):
    train, test = synthetic(seed=3)
    p = hour_profiles(train)
    m = UebaModel().fit(vectors(train, p))
    path = m.save(tmp_path, keep=2)
    meta = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    assert meta["version"] == m.version and meta["features"] == FEATURES
    m2 = UebaModel.load(path)
    x = vectors(test[:50], p)
    ev = [r.events for r in test[:50]]
    assert [s.score for s in m.score(x, ev)] == [s.score for s in m2.score(x, ev)]
    # rétention
    for _ in range(3):
        UebaModel().fit(vectors(train, p)).save(tmp_path, keep=2)
    assert len(list(tmp_path.glob("*.joblib"))) <= 2


def test_evaluation_is_reproducible_and_useful():
    a, b = evaluate(42, "ecod"), evaluate(42, "ecod")
    a.pop("threshold"), b.pop("threshold")
    assert a == b
    # les anomalies franches sont toutes trouvées ; l'explication pointe la bonne cause
    for kind in ("nuit", "spray", "lateral"):
        assert a["by_kind"][kind]["detected"] == a["by_kind"][kind]["injected"], a
    assert a["false_positive_rate"] < 0.01, a
    assert a["explained_top_dimension"] >= 0.8, a


def test_anomaly_event_is_valid_for_the_engine():
    train, _ = synthetic(seed=1)
    p = hour_profiles(train)
    m = UebaModel().fit(vectors(train, p))
    row = HourAggregate("alice", datetime(2026, 11, 13, 3, tzinfo=timezone.utc), success=15, src_ips=6, hosts=5)
    x = vectors([row], p)
    s = m.score(x, [row.events])[0]
    ev, msg_id = anomaly_event(row, x[0], s, m, synthetic=True)
    assert ev["@timestamp"].endswith("Z") and datetime.fromisoformat(ev["@timestamp"].replace("Z", "+00:00"))
    assert ev["event"]["module"] == "ueba" and ev["event"]["dataset"] == "ueba.anomaly"
    assert ev["labels"]["synthetic"] == "true"
    assert set(ev["siem"]["ueba"]["contributions"]) == set(FEATURES)
    assert "alice" in ev["message"]
    # même anomalie, même identifiant : pas de doublon dans NATS
    assert anomaly_event(row, x[0], s, m)[1] == msg_id
