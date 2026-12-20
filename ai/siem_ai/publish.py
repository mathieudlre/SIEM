"""Publication des anomalies : un ÉVÉNEMENT par (compte, heure) sur ``events.ueba``.

Le moteur l'analyse comme n'importe quel événement : une règle Sigma
(``rules/sigma/ueba/``) en fait une alerte ``low``, qui passe ensuite par le
score de risque, le RBA et le regroupement en incidents. ``Nats-Msg-Id`` est
dérivé du compte, de l'heure et de la version du modèle : republier la même
anomalie ne crée pas de doublon.
"""

from __future__ import annotations

import hashlib
import json
import os
import ssl
from datetime import datetime, timedelta, timezone

from .features import FEATURES, HourAggregate
from .model import Scored, UebaModel, describe

SUBJECT = "events.ueba"


def anomaly_event(row: HourAggregate, values: list[float], scored: Scored, model: UebaModel, synthetic: bool = False) -> tuple[dict, str]:
    named = dict(zip(FEATURES, values))
    end = row.hour + timedelta(hours=1)
    msg_id = hashlib.sha256(f"ueba|{row.user}|{row.hour.isoformat()}|{model.version}".encode()).hexdigest()
    event = {
        "@timestamp": end.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "message": describe(row.user, row.hour, named, scored),
        "event": {
            "kind": "event",
            "module": "ueba",
            "dataset": "ueba.anomaly",
            "category": ["authentication"],
            "type": ["info"],
            "hash": msg_id,
        },
        "user": {"name": row.user},
        "siem": {
            "ueba": {
                "model": model.kind,
                "model_version": model.version,
                "score": round(scored.score, 4),
                "threshold": round(model.threshold, 4),
                "window_start": row.hour.isoformat(),
                "window_end": end.isoformat(),
                "features": named,
                "contributions": scored.contributions,
                "typical": scored.typical,
            }
        },
    }
    if synthetic:
        event["labels"] = {"synthetic": "true"}
    return event, msg_id


async def publish(events: list[tuple[dict, str]]) -> int:
    """Publie dans JetStream (TLS mutuel, compte ``ai`` : ce seul sujet)."""
    import nats

    with open(os.environ.get("NATS_PASSWORD_FILE", "/run/secrets/nats_ai_password"), encoding="utf-8") as f:
        password = f.read().strip()
    tls = ssl.create_default_context(cafile=os.environ.get("NATS_CA_FILE", "/etc/siem/tls/ca.crt"))
    tls.load_cert_chain(
        os.environ.get("NATS_CERT_FILE", "/etc/siem/tls/client.crt"),
        os.environ.get("NATS_KEY_FILE", "/etc/siem/tls/client.key"),
    )
    nc = await nats.connect(
        os.environ.get("NATS_URL", "tls://nats:4222"),
        user=os.environ.get("NATS_USER", "ai"),
        password=password,
        tls=tls,
        name="siem-ai",
    )
    try:
        js = nc.jetstream()
        for event, msg_id in events:
            await js.publish(SUBJECT, json.dumps(event, ensure_ascii=False).encode(), headers={"Nats-Msg-Id": msg_id})
    finally:
        await nc.drain()
    return len(events)
