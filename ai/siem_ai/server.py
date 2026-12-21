"""Point d'entrée HTTPS de l'assistant (lot 12) : TLS mutuel, siem-api seul.

- certificat client OBLIGATOIRE, signé par la CA du lab, et de CN autorisé
  (``AI_ALLOWED_CLIENT``, « siem-api ») : aucun autre service ne peut appeler
  le modèle, et l'analyste passe toujours par l'authentification et le RBAC de
  siem-api ;
- corps limité à 512 Kio, un seul appel au modèle à la fois (le CPU du poste
  est la ressource rare) : au-delà de 5 s d'attente, réponse 503 ;
- aucune route d'écriture : le service ne fait que lire le contexte reçu et
  répondre.
"""

from __future__ import annotations

import json
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .assist import analyze
from . import search_plan
from .remote import provider_from_env

MAX_BODY = 512 * 1024
BUSY_WAIT_SECS = 5.0


def tls_context(tls_dir: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tls_dir / "server.crt", tls_dir / "server.key")
    ctx.load_verify_locations(tls_dir / "ca.crt")
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def peer_cn(cert: dict | None) -> str | None:
    for rdn in (cert or {}).get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "siem-ai"
    sys_version = ""
    provider = None          # fixé par serve()
    allowed_client = "siem-api"
    gate = threading.Semaphore(1)

    def log_message(self, fmt, *args):  # journal JSON du service, pas celui d'http.server
        pass

    def _reply(self, code: int, body: dict) -> None:
        data = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self) -> bool:
        if peer_cn(self.connection.getpeercert()) != self.allowed_client:
            self._reply(403, {"error": "client non autorisé"})
            return False
        return True

    def do_GET(self):
        if not self._authorized():
            return
        if self.path == "/health":
            self._reply(200, {"status": "ok", "provider": self.provider.name})
        else:
            self._reply(404, {"error": "route inconnue"})

    def do_POST(self):
        if not self._authorized():
            return
        if self.path not in ("/v1/analyze", "/v1/search-plan"):
            self._reply(404, {"error": "route inconnue"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            self._reply(413, {"error": f"corps vide ou supérieur à {MAX_BODY} octets"})
            return
        try:
            req = json.loads(self.rfile.read(length))
            if self.path == "/v1/search-plan":
                question = req["question"]
                if not isinstance(question, str):
                    raise ValueError
                kind, context = "search", None
            else:
                kind, context = req["kind"], req["context"]
                if kind not in ("alert", "incident") or not isinstance(context, dict):
                    raise ValueError
        except (ValueError, KeyError, TypeError):
            self._reply(400, {"error": "attendu : {kind: alert|incident, context: {...}} ou {question: \"...\"}"})
            return
        if not self.gate.acquire(timeout=BUSY_WAIT_SECS):
            self._reply(503, {"error": "assistant occupé, réessayer"})
            return
        try:
            if kind == "search":
                result = search_plan.plan(question, self.provider, self.provider.name)
            else:
                result = analyze(kind, context, self.provider, self.provider.name)
        finally:
            self.gate.release()
        self._reply(200, result)


def serve(provider=None) -> ThreadingHTTPServer:
    """Démarre l'écoute dans un fil d'exécution ; renvoie le serveur."""
    Handler.provider = provider or provider_from_env()   # Ollama local par défaut (lot 12b)
    Handler.allowed_client = os.environ.get("AI_ALLOWED_CLIENT", "siem-api")
    host, port = os.environ.get("AI_LISTEN", "0.0.0.0:9110").rsplit(":", 1)
    httpd = ThreadingHTTPServer((host, int(port)), Handler)
    httpd.socket = tls_context(Path(os.environ.get("AI_TLS_DIR", "/etc/siem/tls"))).wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, name="assistant", daemon=True).start()
    return httpd
