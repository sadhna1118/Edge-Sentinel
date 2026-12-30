"""BaseParser contract and intermediate raw/parsed telemetry structures."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class RawEnvelope:
    source_type: str
    payload: Dict[str, Any] = field(default_factory=dict)
    raw_line: str = ""
    device_hint: Optional[str] = None
    received_at: Optional[str] = None


@dataclass
class ParsedSignal:
    parser_name: str
    vendor: str
    plane: str  # auth, config, tunnel, routing, flow, ticket
    event_type: str
    raw_timestamp: str
    device_ref: str
    actor_ref: str
    severity_hint: float  # 0.0 - 1.0
    scope_tag: str
    summary: str
    raw_excerpt: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    ticket_id: Optional[str] = None
    scenario_tag: Optional[str] = None


class BaseParser(ABC):
    """Adding a new edge device vendor requires only subclassing BaseParser."""

    parser_name: str = ""
    vendor: str = ""
    supported_source_types: tuple[str, ...] = ()
    plane: str = ""
    description: str = ""
    version: str = "1.0.0"

    @abstractmethod
    def can_parse(self, envelope: RawEnvelope) -> bool:
        """Return True if this parser handles the incoming envelope."""

    @abstractmethod
    def parse(self, envelope: RawEnvelope) -> ParsedSignal:
        """Convert raw vendor telemetry into a ParsedSignal."""

    def metadata(self) -> Dict[str, Any]:
        return {
            "parser_name": self.parser_name,
            "vendor": self.vendor,
            "plane": self.plane,
            "supported_source_types": list(self.supported_source_types),
            "description": self.description,
            "version": self.version,
        }
