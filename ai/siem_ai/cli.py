"""Point d'entrée : ``python -m siem_ai <commande>``.

- ``evaluate``     : métriques sur données synthétiques étiquetées (ECOD et
                     Isolation Forest), reproductibles (``--seed``)
- ``run-once``     : apprentissage sur la période de référence, score de la
                     dernière heure complète, publication des anomalies
- ``serve``        : ``run-once`` toutes les ``UEBA_INTERVAL_SECS`` secondes
- ``publish-test`` : publie UNE anomalie synthétique étiquetée
                     (``labels.synthetic``) pour vérifier la chaîne de bout en bout
- ``healthcheck``  : sonde Docker (dernier cycle récent)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__
from .evaluate import evaluate, markdown
from .features import HourAggregate, hour_profiles, vectors
from .model import UebaModel, describe
from .publish import anomaly_event, publish

HEARTBEAT = Path(os.environ.get("UEBA_HEARTBEAT", "/tmp/siem-ai-heartbeat"))


def log(message: str, **fields) -> None:
    print(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), "message": message, **fields}, ensure_ascii=False), flush=True)


def run_once(now: datetime | None = None) -> dict:
    from .sources import OpenSearch

    now = now or datetime.now(timezone.utc)
    current = now.replace(minute=0, second=0, microsecond=0)
    window_start = current - timedelta(hours=1)
    baseline_start = window_start - timedelta(days=int(os.environ.get("UEBA_BASELINE_DAYS", "7")))
    os_client = OpenSearch.from_env()
    history = os_client.hourly(baseline_start, window_start)
    latest = os_client.hourly(window_start, current)
    summary = {"window_start": window_start.isoformat(), "baseline_hours": len(history), "scored_hours": len(latest), "anomalies": 0}
    model = UebaModel(
        kind=os.environ.get("UEBA_MODEL", "ecod"),
        contamination=float(os.environ.get("UEBA_CONTAMINATION", "0.005")),
        min_events=int(os.environ.get("UEBA_MIN_EVENTS", "3")),
    )
    profiles = hour_profiles(history)
    try:
        model.fit(vectors(history, profiles))
    except ValueError as e:
        log("UEBA : apprentissage impossible, cycle sauté", reason=str(e), **summary)
        return summary
    model.save(Path(os.environ.get("UEBA_MODEL_DIR", "/models")))
    x = vectors(latest, profiles)
    scored = model.score(x, [r.events for r in latest])
    events = [anomaly_event(r, v, s, model) for r, v, s in zip(latest, x, scored) if s.anomalous]
    if events:
        asyncio.run(publish(events))
    summary.update(anomalies=len(events), model_version=model.version, threshold=model.threshold)
    log("UEBA : cycle terminé", **summary)
    return summary


def publish_test() -> str:
    """Anomalie synthétique (compte « ueba-test ») : vérifie siem-ai -> NATS -> moteur -> alerte."""
    rng_rows = [HourAggregate("ueba-test", datetime(2026, 1, 1, h % 24, tzinfo=timezone.utc) + timedelta(days=h // 24), success=1 + h % 3, failure=h % 2, src_ips=1, hosts=1 + h % 2) for h in range(9, 9 + 24 * 6) if 9 <= h % 24 < 18]
    profiles = hour_profiles(rng_rows)
    model = UebaModel().fit(vectors(rng_rows, profiles))
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    row = HourAggregate("ueba-test", now.replace(hour=3), success=15, failure=1, src_ips=6, hosts=5)
    x = vectors([row], profiles)
    s = model.score(x, [row.events])[0]
    event, msg_id = anomaly_event(row, x[0], s, model, synthetic=True)
    asyncio.run(publish([(event, msg_id)]))
    log("UEBA : anomalie de test publiée", user="ueba-test", anomalous=s.anomalous, score=round(s.score, 2), detail=event["message"])
    return msg_id


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="siem-ai", description=f"UEBA du SIEM de lab ({__version__})")
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("evaluate")
    e.add_argument("--seed", type=int, default=42)
    e.add_argument("--json", type=Path)
    sub.add_parser("run-once")
    sub.add_parser("serve")
    sub.add_parser("publish-test")
    sub.add_parser("healthcheck")
    a = sub.add_parser("assist-eval", help="évaluation de l'assistant face à l'injection de prompt (Ollama)")
    a.add_argument("--json", type=Path)
    args = p.parse_args(argv)

    if args.cmd == "evaluate":
        results = [evaluate(args.seed, "ecod"), evaluate(args.seed, "iforest")]
        if args.json:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
        print(markdown(results))
        return 0
    if args.cmd == "run-once":
        print(json.dumps(run_once(), ensure_ascii=False))
        return 0
    if args.cmd == "publish-test":
        print(publish_test())
        return 0
    if args.cmd == "assist-eval":
        from .assist import Ollama
        from .assist_eval import markdown as assist_markdown, run as assist_run

        provider = Ollama()
        summary = assist_run(provider, provider.name)
        if args.json:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        print(assist_markdown(summary))
        return 0
    if args.cmd == "healthcheck":
        max_age = 3 * int(os.environ.get("UEBA_INTERVAL_SECS", "3600"))
        return 0 if HEARTBEAT.exists() and time.time() - HEARTBEAT.stat().st_mtime < max_age else 1
    # serve
    interval = int(os.environ.get("UEBA_INTERVAL_SECS", "3600"))
    # Assistant SOC (lot 12) : écoute HTTPS mTLS si son certificat serveur existe
    tls_dir = Path(os.environ.get("AI_TLS_DIR", "/etc/siem/tls"))
    assistant = os.environ.get("AI_ASSISTANT", "1") == "1" and (tls_dir / "server.crt").exists()
    if assistant:
        from .server import serve as serve_assistant

        serve_assistant()
    log("siem-ai démarré", version=__version__, interval_secs=interval, assistant=assistant)
    while True:
        try:
            run_once()
        except Exception as e:  # un cycle raté ne tue pas le service
            log("UEBA : cycle en échec", error=f"{type(e).__name__}: {e}")
        HEARTBEAT.write_text(datetime.now(timezone.utc).isoformat())
        time.sleep(interval)


if __name__ == "__main__":
    sys.exit(main())
