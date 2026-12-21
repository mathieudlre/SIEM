"""siem-ai : analyse comportementale (UEBA) du SIEM de lab (lot 11).

L'IA produit des SIGNAUX ; le moteur déterministe décide. Une anomalie est
publiée comme un événement `events.ueba` sur NATS ; une règle Sigma la
transforme en alerte `low` expliquée (ADR-0009). siem-ai n'a aucun droit
d'action : lecture des événements dans OpenSearch, publication sur un seul
sujet NATS.
"""

__version__ = "0.12.0"
