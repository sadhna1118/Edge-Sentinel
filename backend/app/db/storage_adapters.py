"""Pluggable telemetry storage adapters: SQLite (default), ClickHouse, OpenSearch."""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, List
from urllib.parse import quote, urlparse

import httpx
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.models import TelemetryEvent

logger = logging.getLogger("edgesentinel.storage")


class TelemetryStorageAdapter(ABC):
    """Abstract storage adapter allowing drop-in ClickHouse / OpenSearch scaling."""

    backend_name: str

    @abstractmethod
    def index_event(self, db: Session, event_dict: Dict[str, Any]) -> None:
        """Persist or forward a normalized telemetry event."""

    @abstractmethod
    def recent_events(self, db: Session, limit: int = 100) -> List[Dict[str, Any]]:
        """Query the most recent normalized telemetry events."""

    @abstractmethod
    def health(self) -> Dict[str, Any]:
        """Return adapter health metadata."""


class SQLiteStorageAdapter(TelemetryStorageAdapter):
    """Default local SQLite storage adapter backed by SQLAlchemy parameterized queries."""

    backend_name = "sqlite"

    def index_event(self, db: Session, event_dict: Dict[str, Any]) -> None:
        # Primary write occurs via TelemetryEvent ORM model inside the pipeline transaction.
        return None

    def recent_events(self, db: Session, limit: int = 100) -> List[Dict[str, Any]]:
        stmt = select(TelemetryEvent).order_by(desc(TelemetryEvent.timestamp)).limit(min(limit, 500))
        rows = db.execute(stmt).scalars().all()
        return [
            {
                "event_id": row.event_id,
                "timestamp": row.timestamp.isoformat(),
                "parser_name": row.parser_name,
                "vendor": row.vendor,
                "plane": row.plane,
                "device_id": row.device_id,
                "actor_id": row.actor_id,
                "event_type": row.event_type,
                "anomaly_score": round(row.anomaly_score, 4),
                "ticket_status": row.ticket_status,
                "summary": row.summary,
            }
            for row in rows
        ]

    def health(self) -> Dict[str, Any]:
        return {"backend": self.backend_name, "status": "active", "mode": "local_sqlite_wal"}


def _sanitize_endpoint_url(endpoint_url: str) -> str:
    cleaned = endpoint_url.strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Storage adapter endpoint URL must use http:// or https://")
    return cleaned


class ClickHouseStorageAdapter(TelemetryStorageAdapter):
    """Pluggable ClickHouse HTTP adapter (Stage 3 high-volume telemetry sink)."""

    backend_name = "clickhouse"

    def __init__(self, endpoint_url: str) -> None:
        self.endpoint_url = _sanitize_endpoint_url(endpoint_url)
        self._fallback = SQLiteStorageAdapter()

    def index_event(self, db: Session, event_dict: Dict[str, Any]) -> None:
        if not self.endpoint_url:
            return
        payload = json.dumps(event_dict, default=str) + "\n"
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.post(
                    f"{self.endpoint_url}/",
                    params={"query": "INSERT INTO edgesentinel_events FORMAT JSONEachRow"},
                    content=payload.encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                resp.raise_for_status()
        except httpx.HTTPError as exc:
            logger.warning("ClickHouse forward failed (SQLite copy retained): %s", exc)

    def recent_events(self, db: Session, limit: int = 100) -> List[Dict[str, Any]]:
        if not self.endpoint_url:
            return self._fallback.recent_events(db, limit)
        safe_limit = max(1, min(int(limit), 500))
        query = f"SELECT * FROM edgesentinel_events ORDER BY timestamp DESC LIMIT {safe_limit} FORMAT JSON"
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.post(f"{self.endpoint_url}/", content=query.encode("utf-8"))
                resp.raise_for_status()
                return resp.json().get("data", [])
        except (httpx.HTTPError, ValueError):
            return self._fallback.recent_events(db, limit)

    def health(self) -> Dict[str, Any]:
        return {
            "backend": self.backend_name,
            "configured": bool(self.endpoint_url),
            "status": "configured" if self.endpoint_url else "standby_sqlite_fallback",
        }


class OpenSearchStorageAdapter(TelemetryStorageAdapter):
    """Pluggable OpenSearch REST adapter (Stage 3 SOC search & retention sink)."""

    backend_name = "opensearch"

    def __init__(self, endpoint_url: str) -> None:
        self.endpoint_url = _sanitize_endpoint_url(endpoint_url)
        self._fallback = SQLiteStorageAdapter()

    def index_event(self, db: Session, event_dict: Dict[str, Any]) -> None:
        if not self.endpoint_url:
            return
        safe_event_id = quote(str(event_dict.get("event_id", "")), safe="")
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.put(
                    f"{self.endpoint_url}/edgesentinel-telemetry/_doc/{safe_event_id}",
                    json=event_dict,
                )
                resp.raise_for_status()
        except httpx.HTTPError as exc:
            logger.warning("OpenSearch index failed (SQLite copy retained): %s", exc)

    def recent_events(self, db: Session, limit: int = 100) -> List[Dict[str, Any]]:
        if not self.endpoint_url:
            return self._fallback.recent_events(db, limit)
        safe_limit = max(1, min(int(limit), 500))
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.post(
                    f"{self.endpoint_url}/edgesentinel-telemetry/_search",
                    json={"size": safe_limit, "sort": [{"timestamp": {"order": "desc"}}]},
                )
                resp.raise_for_status()
                hits = resp.json().get("hits", {}).get("hits", [])
                return [hit.get("_source", {}) for hit in hits]
        except (httpx.HTTPError, ValueError):
            return self._fallback.recent_events(db, limit)

    def health(self) -> Dict[str, Any]:
        return {
            "backend": self.backend_name,
            "configured": bool(self.endpoint_url),
            "status": "configured" if self.endpoint_url else "standby_sqlite_fallback",
        }


def get_storage_adapter() -> TelemetryStorageAdapter:
    settings = get_settings()
    if settings.storage_backend == "clickhouse":
        return ClickHouseStorageAdapter(settings.clickhouse_url)
    if settings.storage_backend == "opensearch":
        return OpenSearchStorageAdapter(settings.opensearch_url)
    return SQLiteStorageAdapter()
