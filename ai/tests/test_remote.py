"""Fournisseur distant et pseudonymisation (lot 12b), sans réseau."""

import json

from siem_ai import assist, remote
from siem_ai.pseudo import Pseudonymizer

ALERT_ID = "0f6c5f7e-2222-4c2e-9d7a-000000000002"
CTX = {
    "state": {"alert_id": ALERT_ID},
    "alert": {"rule": {"name": "Bruteforce SSH"}, "source": {"ip": "198.51.100.23"}, "user": {"name": "alice"},
              "host": {"name": "victim-linux"},
              "siem": {"source_event_id": "ev-9", "source_event": {
                  "message": "Failed password for alice from 198.51.100.23 (contact bob@example.org)",
                  "source": {"ip": "198.51.100.23"}}}},
}
SECRETS = ("198.51.100.23", "alice", "victim-linux", "bob@example.org")


def test_round_trip_and_stable_tokens():
    p = Pseudonymizer()
    docs = p.apply([{"id": "a", "type": "t", "fields": {"source.ip": "10.1.2.3", "user.name": "alice",
                                                         "message": "alice depuis 10.1.2.3 puis 10.1.2.30"}}])
    msg = docs[0]["fields"]["message"]
    assert "alice" not in msg and "10.1.2.3" not in msg
    assert docs[0]["fields"]["source.ip"] == "IP_1" and "IP_2" in msg       # 10.1.2.30 distinct
    assert p.restore({"t": ["COMPTE_1 vient de IP_1, pas de IP_2"]}) == {"t": ["alice vient de 10.1.2.3, pas de 10.1.2.30"]}


def test_remote_provider_never_receives_identifying_values(monkeypatch, tmp_path):
    key = tmp_path / "key"
    key.write_text("cle-de-test")
    sent = {}

    class Resp:
        def raise_for_status(self):
            pass

        def json(self):
            answer = {"summary": "Bruteforce de COMPTE_1 depuis IP_1 sur HOTE_1.",
                      "facts": [{"text": "Échecs pour COMPTE_1 depuis IP_1", "citations": [f"alert:{ALERT_ID}"]}],
                      "hypotheses": [], "next_steps": ["Contacter EMAIL_1"]}
            return {"choices": [{"message": {"content": json.dumps(answer)}}], "usage": {"prompt_tokens": 50, "completion_tokens": 20}}

    def fake_post(url, json=None, timeout=None, headers=None):
        sent.update(url=url, body=json, headers=headers)
        return Resp()

    monkeypatch.setattr(remote.httpx, "post", fake_post)
    provider = remote.RemoteChat(url="https://llm.example", model="m", key_file=str(key))
    r = assist.analyze("alert", CTX, provider, provider.name)

    payload = json.dumps(sent["body"], ensure_ascii=False)
    assert not [s for s in SECRETS if s in payload], "valeur identifiante envoyée"
    assert sent["url"] == "https://llm.example/chat/completions"
    assert sent["headers"]["Authorization"] == "Bearer cle-de-test"
    assert r["status"] == "verified" and r["pseudonymized"] and r["pseudonyms"] >= 4
    assert r["output"]["summary"] == "Bruteforce de alice depuis 198.51.100.23 sur victim-linux."
    assert r["output"]["next_steps"] == ["Contacter bob@example.org"]


def test_local_provider_is_not_pseudonymized():
    def local(messages, schema):
        return json.dumps({"summary": "Bruteforce de alice depuis 198.51.100.23.",
                           "facts": [{"text": "Échecs pour alice", "citations": [f"alert:{ALERT_ID}"]}],
                           "hypotheses": [], "next_steps": []}), {}
    r = assist.analyze("alert", CTX, local, "local")
    assert r["status"] == "verified" and r["pseudonymized"] is False


def test_remote_is_off_by_default(monkeypatch):
    monkeypatch.delenv("AI_PROVIDER", raising=False)
    assert remote.provider_from_env().name.startswith("ollama:")
