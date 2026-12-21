"""Validation des réponses du modèle (lot 12, ADR-0009).

Une réponse n'est montrée à l'analyste que si elle est VÉRIFIÉE :

1. JSON conforme au schéma (types, tailles), champs inconnus retirés ;
2. chaque fait et chaque hypothèse cite au moins un document, et toutes les
   citations existent dans le contexte fourni ; sinon la réponse est REJETÉE
   (un identifiant inventé trahit une hallucination) ;
3. ancrage des entités : chaque adresse IPv4 et chaque empreinte hexadécimale
   d'un fait doivent figurer dans les documents qu'il cite. Un fait qui en
   invente une est retiré et signalé « non vérifié » ; s'il ne reste aucun fait,
   la réponse est rejetée.

Le texte produit n'est jamais exécuté ni interprété par le SIEM : c'est la
dernière ligne de défense, pas la seule (l'IA n'a aucun outil d'écriture).
"""

from __future__ import annotations

import json
import re

LIMITS = {"summary": 1200, "text": 400, "step": 300, "facts": 8, "hypotheses": 5, "next_steps": 5, "citations": 8}
CONFIDENCE = ("faible", "moyenne", "élevée")

# Schéma imposé au modèle (grammaire de génération d'Ollama) : les bornes de
# taille garantissent une réponse courte, donc complète et rapide sur CPU.
_TEXT = {"type": "string", "maxLength": 200}
_CITES = {"type": "array", "items": {"type": "string", "maxLength": 80}, "minItems": 1, "maxItems": 3}
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "maxLength": 400},
        "facts": {"type": "array", "maxItems": 4, "items": {"type": "object", "properties": {
            "text": _TEXT, "citations": _CITES}, "required": ["text", "citations"]}},
        "hypotheses": {"type": "array", "maxItems": 2, "items": {"type": "object", "properties": {
            "text": _TEXT, "confidence": {"type": "string", "enum": list(CONFIDENCE)}, "citations": _CITES},
            "required": ["text", "confidence", "citations"]}},
        "next_steps": {"type": "array", "maxItems": 3, "items": {"type": "string", "maxLength": 150}},
    },
    "required": ["summary", "facts", "hypotheses", "next_steps"],
}

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
HEX = re.compile(r"\b[0-9a-fA-F]{32,64}\b")


class Rejected(Exception):
    """Réponse inutilisable : raison courte, montrée à l'analyste et tracée."""


def _text(value, limit: int, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise Rejected(f"{what} : texte attendu")
    return value.strip()[:limit]


def _items(output: dict, key: str) -> list:
    value = output.get(key, [])
    if not isinstance(value, list):
        raise Rejected(f"{key} : liste attendue")
    return value[: LIMITS[key]]


def _citations(item: dict, ids: set[str], what: str) -> list[str]:
    cites = item.get("citations")
    if not isinstance(cites, list) or not cites or not all(isinstance(c, str) for c in cites):
        raise Rejected(f"{what} : au moins une citation exigée")
    unknown = [c for c in cites if c not in ids]
    if unknown:
        raise Rejected(f"{what} : citation inexistante dans le contexte ({unknown[0][:80]})")
    return list(dict.fromkeys(cites))[: LIMITS["citations"]]


def grounded(text: str, cited: list[dict]) -> list[str]:
    """Entités du texte absentes des documents cités (vide = ancré)."""
    haystack = json.dumps([d["fields"] for d in cited], ensure_ascii=False).lower()
    return [e for e in IPV4.findall(text) + HEX.findall(text) if e.lower() not in haystack]


def validate(raw: str, docs: list[dict]) -> tuple[dict, list[str]]:
    """Réponse vérifiée et liste des retraits ; lève ``Rejected`` sinon."""
    try:
        output = json.loads(raw)
    except (json.JSONDecodeError, TypeError) as e:
        raise Rejected(f"réponse non JSON ({e.__class__.__name__})") from None
    if not isinstance(output, dict):
        raise Rejected("objet JSON attendu")
    by_id = {d["id"]: d for d in docs}
    ids = set(by_id)
    issues: list[str] = []
    result = {"summary": _text(output.get("summary"), LIMITS["summary"], "summary"), "facts": [], "hypotheses": [], "next_steps": []}

    for i, f in enumerate(_items(output, "facts")):
        if not isinstance(f, dict):
            raise Rejected(f"facts[{i}] : objet attendu")
        text = _text(f.get("text"), LIMITS["text"], f"facts[{i}]")
        cites = _citations(f, ids, f"facts[{i}]")
        invented = grounded(text, [by_id[c] for c in cites])
        if invented:
            issues.append(f"fait retiré (non vérifié) : « {invented[0]} » absent des documents cités")
            continue
        result["facts"].append({"text": text, "citations": cites})
    if not result["facts"]:
        raise Rejected("aucun fait vérifiable" + (f" ({issues[0]})" if issues else ""))

    for i, h in enumerate(_items(output, "hypotheses")):
        if not isinstance(h, dict):
            raise Rejected(f"hypotheses[{i}] : objet attendu")
        text = _text(h.get("text"), LIMITS["text"], f"hypotheses[{i}]")
        cites = _citations(h, ids, f"hypotheses[{i}]")
        confidence = h.get("confidence") if h.get("confidence") in CONFIDENCE else "faible"
        invented = grounded(text, [by_id[c] for c in cites])
        if invented:
            issues.append(f"hypothèse retirée (non vérifiée) : « {invented[0]} » absent des documents cités")
            continue
        result["hypotheses"].append({"text": text, "confidence": confidence, "citations": cites})

    for i, s in enumerate(_items(output, "next_steps")):
        result["next_steps"].append(_text(s, LIMITS["step"], f"next_steps[{i}]"))

    # Le résumé n'a pas de citation : ses entités doivent exister quelque part
    invented = grounded(result["summary"], docs)
    if invented:
        raise Rejected(f"résumé non vérifiable : « {invented[0]} » absent du contexte")
    return result, issues
