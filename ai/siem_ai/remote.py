"""Fournisseur DISTANT optionnel (lot 12b, ADR-0009), désactivé par défaut.

API « chat completions » compatible OpenAI (de nombreux fournisseurs et
passerelles l'exposent). Activé seulement si ``AI_PROVIDER=remote`` ET si
``AI_REMOTE_URL``, ``AI_REMOTE_MODEL`` et ``AI_REMOTE_KEY_FILE`` sont fournis.
Les documents sont TOUJOURS pseudonymisés avant l'envoi (``pseudo.py``), et le
réseau interne de siem-ai n'a pas de sortie : il faut en plus la surcharge
Compose ``docker-compose.ai-remote.yml`` (choix explicite de l'exploitant).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

import httpx


@dataclass
class RemoteChat:
    url: str = field(default_factory=lambda: os.environ.get("AI_REMOTE_URL", "").rstrip("/"))
    model: str = field(default_factory=lambda: os.environ.get("AI_REMOTE_MODEL", ""))
    key_file: str = field(default_factory=lambda: os.environ.get("AI_REMOTE_KEY_FILE", "/run/secrets/ai_remote_key"))
    timeout: float = field(default_factory=lambda: float(os.environ.get("AI_LLM_TIMEOUT_SECS", "120")))
    max_tokens: int = field(default_factory=lambda: int(os.environ.get("AI_LLM_MAX_TOKENS", "1200")))
    remote: bool = True   # déclenche la pseudonymisation dans assist.py

    @property
    def name(self) -> str:
        return f"remote:{self.model}"

    def configured(self) -> bool:
        return bool(self.url and self.model and os.path.exists(self.key_file))

    def __call__(self, messages: list[dict], schema: dict) -> tuple[str, dict]:
        with open(self.key_file, encoding="utf-8") as f:
            key = f.read().strip()
        body = {
            "model": self.model, "messages": messages, "temperature": 0, "max_tokens": self.max_tokens,
            "response_format": {"type": "json_schema", "json_schema": {"name": "reponse", "schema": schema}},
        }
        r = httpx.post(f"{self.url}/chat/completions", json=body, timeout=self.timeout,
                       headers={"Authorization": f"Bearer {key}"})
        r.raise_for_status()
        data = r.json()
        usage = data.get("usage") or {}
        content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        return content, {"prompt_tokens": usage.get("prompt_tokens", 0), "completion_tokens": usage.get("completion_tokens", 0)}


def provider_from_env():
    """Fournisseur choisi par ``AI_PROVIDER`` (``ollama`` par défaut)."""
    from .assist import Ollama

    if os.environ.get("AI_PROVIDER", "ollama") == "remote":
        remote = RemoteChat()
        if not remote.configured():
            raise RuntimeError("AI_PROVIDER=remote : AI_REMOTE_URL, AI_REMOTE_MODEL et la clé (AI_REMOTE_KEY_FILE) sont requis")
        return remote
    return Ollama()
