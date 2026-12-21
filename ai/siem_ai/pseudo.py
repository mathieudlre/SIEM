"""Pseudonymisation avant un fournisseur DISTANT (lot 12b, ADR-0009).

Avant tout envoi hors du poste, les entités identifiantes des documents
(adresses IP, comptes, hôtes, adresses électroniques, domaines, comptes cloud)
sont remplacées par des jetons stables (``IP_1``, ``COMPTE_2``…). La table de
correspondance reste dans siem-ai, en mémoire, le temps d'UNE analyse ; la
réponse du modèle est ensuite rétablie avec les vraies valeurs.

Limite assumée : seules ces familles d'entités sont couvertes. Un nom propre
dans un message libre (« le portable de Bob ») part tel quel ; c'est pourquoi le
fournisseur distant est désactivé par défaut.
"""

from __future__ import annotations

import re

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")

# Champ ECS -> famille de jeton
FIELDS = {
    "user.name": "COMPTE", "user.email": "EMAIL", "user.domain": "DOMAINE", "user.target.name": "COMPTE",
    "host.name": "HOTE", "host.hostname": "HOTE", "observer.name": "HOTE",
    "source.domain": "DOMAINE", "destination.domain": "DOMAINE", "url.domain": "DOMAINE", "dns.question.name": "DOMAINE",
    "cloud.account.id": "COMPTE_CLOUD",
}


class Pseudonymizer:
    def __init__(self) -> None:
        self.forward: dict[str, str] = {}
        self.counters: dict[str, int] = {}

    def token(self, value: str, family: str) -> str:
        if value not in self.forward:
            self.counters[family] = self.counters.get(family, 0) + 1
            self.forward[value] = f"{family}_{self.counters[family]}"
        return self.forward[value]

    def _family(self, key: str) -> str | None:
        if key.endswith(".ip") or key in ("related.ip", "client.ip", "server.ip"):
            return "IP"
        return FIELDS.get(key)

    def text(self, s: str) -> str:
        """Remplace dans un texte libre les valeurs connues, puis IP et e-mails."""
        # bornes : « 10.1.2.3 » ne doit pas toucher « 10.1.2.30 », ni « bob » « bobby »
        for value in sorted(self.forward, key=len, reverse=True):
            if len(value) >= 3:
                s = re.sub(rf"(?<![\w.@-]){re.escape(value)}(?![\w@-]|\.\w)", self.forward[value], s)
        s = EMAIL.sub(lambda m: self.token(m.group(0), "EMAIL"), s)
        return IPV4.sub(lambda m: self.token(m.group(0), "IP"), s)

    def apply(self, docs: list[dict]) -> list[dict]:
        """Documents pseudonymisés (copie) ; les identifiants citables sont gardés."""
        # 1. valeurs des champs identifiants
        for d in docs:
            for k, v in d["fields"].items():
                family = self._family(k)
                if family and isinstance(v, str) and v:
                    for part in (p.strip() for p in v.split(",")):
                        if part:
                            self.token(part, family)
        # 2. remplacement partout, texte libre compris
        out = []
        for d in docs:
            fields = {k: (self.text(v) if isinstance(v, str) else v) for k, v in d["fields"].items()}
            out.append({"id": d["id"], "type": d["type"], "fields": fields})
        return out

    def restore(self, value):
        """Rétablit les vraies valeurs dans la réponse (chaînes, listes, objets)."""
        if isinstance(value, str):
            for real, tok in sorted(self.forward.items(), key=lambda kv: len(kv[1]), reverse=True):
                value = re.sub(rf"\b{re.escape(tok)}\b", real.replace("\\", "\\\\"), value)
            return value
        if isinstance(value, list):
            return [self.restore(v) for v in value]
        if isinstance(value, dict):
            return {k: self.restore(v) for k, v in value.items()}
        return value
