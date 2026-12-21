"""Assistant SOC : appel du modèle et vérification (lot 12, ADR-0009).

Le fournisseur par défaut est Ollama, local, sur le réseau interne ``siem-ai``
(aucune sortie Internet). Un fournisseur est un simple appelable
``(messages, schema) -> (texte, usage)`` : les tests en injectent un faux, qui
rejoue des réponses écrites à l'avance (y compris des réponses hostiles).
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Callable

import httpx

from . import guard, prompt
from .pseudo import Pseudonymizer

Provider = Callable[[list[dict], dict], tuple[str, dict]]


@dataclass
class Ollama:
    url: str = field(default_factory=lambda: os.environ.get("OLLAMA_URL", "http://ollama:11434"))
    model: str = field(default_factory=lambda: os.environ.get("AI_LLM_MODEL", "qwen3:4b"))
    timeout: float = field(default_factory=lambda: float(os.environ.get("AI_LLM_TIMEOUT_SECS", "120")))
    max_tokens: int = field(default_factory=lambda: int(os.environ.get("AI_LLM_MAX_TOKENS", "1200")))
    context_tokens: int = field(default_factory=lambda: int(os.environ.get("AI_LLM_CONTEXT_TOKENS", "8192")))
    threads: int = field(default_factory=lambda: int(os.environ.get("AI_LLM_THREADS", "0")))  # 0 : choix d'Ollama

    @property
    def name(self) -> str:
        return f"ollama:{self.model}"

    def __call__(self, messages: list[dict], schema: dict) -> tuple[str, dict]:
        body = {
            "model": self.model, "messages": messages, "stream": False, "think": False,
            "format": schema,
            # température nulle : même contexte, même réponse (reproductible)
            "options": {"temperature": 0, "seed": 42, "num_predict": self.max_tokens, "num_ctx": self.context_tokens,
                        **({"num_thread": self.threads} if self.threads else {})},
        }
        r = httpx.post(f"{self.url}/api/chat", json=body, timeout=self.timeout)
        r.raise_for_status()
        data = r.json()
        usage = {"prompt_tokens": data.get("prompt_eval_count", 0), "completion_tokens": data.get("eval_count", 0)}
        return data.get("message", {}).get("content", ""), usage


def analyze(kind: str, context: dict, provider: Provider, provider_name: str) -> dict:
    """Analyse vérifiée, ou rejet motivé ; toujours un résultat traçable.

    Fournisseur distant (``provider.remote``) : documents pseudonymisés avant
    l'envoi, réponse vérifiée sur les pseudonymes PUIS rétablie (lot 12b).
    """
    docs = prompt.documents(kind, context)
    remote = getattr(provider, "remote", False)
    base = {
        "kind": kind, "provider": provider_name, "prompt_version": prompt.PROMPT_VERSION,
        "context_ids": [d["id"] for d in docs], "usage": {}, "issues": [], "pseudonymized": remote,
    }
    if not docs:
        return base | {"status": "rejected", "reason": "contexte vide", "latency_ms": 0}
    pseudo = Pseudonymizer() if remote else None
    sent = pseudo.apply(docs) if pseudo else docs
    started = time.monotonic()
    try:
        raw, usage = provider(prompt.messages(kind, sent), guard.OUTPUT_SCHEMA)
    except (httpx.HTTPError, OSError) as e:
        return base | {"status": "error", "reason": f"fournisseur injoignable ({e.__class__.__name__})",
                       "latency_ms": round((time.monotonic() - started) * 1000)}
    latency = round((time.monotonic() - started) * 1000)
    try:
        output, issues = guard.validate(raw, sent)
    except guard.Rejected as e:
        return base | {"status": "rejected", "reason": str(e), "usage": usage, "latency_ms": latency}
    if pseudo:
        output, issues = pseudo.restore(output), pseudo.restore(issues)
        base["pseudonyms"] = len(pseudo.forward)
    return base | {"status": "verified", "output": output, "issues": issues, "usage": usage, "latency_ms": latency}
