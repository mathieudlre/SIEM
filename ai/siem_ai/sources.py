"""Lecture des agrégats dans OpenSearch (compte en lecture seule ``siem-ai``)."""

from __future__ import annotations

import os
import ssl
from datetime import datetime

import httpx

from .features import HourAggregate, aggregation_query, from_opensearch


class OpenSearch:
    def __init__(self, url: str, user: str, password: str, ca_file: str | None):
        verify: ssl.SSLContext | bool = ssl.create_default_context(cafile=ca_file) if ca_file else True
        self.client = httpx.Client(base_url=url.rstrip("/"), auth=(user, password), verify=verify, timeout=30.0)

    @classmethod
    def from_env(cls) -> "OpenSearch":
        with open(os.environ.get("OPENSEARCH_PASSWORD_FILE", "/run/secrets/opensearch_ai_password"), encoding="utf-8") as f:
            password = f.read().strip()
        return cls(
            os.environ.get("OPENSEARCH_URL", "https://opensearch:9200"),
            os.environ.get("OPENSEARCH_USER", "siem-ai"),
            password,
            os.environ.get("OPENSEARCH_CA_FILE") or None,
        )

    def hourly(self, start: datetime, end: datetime) -> list[HourAggregate]:
        r = self.client.post(
            "/siem-events-*/_search?ignore_unavailable=true&allow_no_indices=true",
            json=aggregation_query(start, end),
        )
        r.raise_for_status()
        return from_opensearch(r.json())
