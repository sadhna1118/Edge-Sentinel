"""Plugin registry for vendor-neutral edge telemetry parsers."""

from __future__ import annotations

from typing import Dict, List, Optional, Type

from app.collector.base import BaseParser, ParsedSignal, RawEnvelope
from app.collector.normalizer import NormalizedEvent, normalize_signal
from app.collector.parsers.config_diff import ConfigDiffParser
from app.collector.parsers.frr_routing import FRRRoutingParser
from app.collector.parsers.netflow_ipfix import NetFlowIPFIXParser
from app.collector.parsers.openwrt_fw import OpenWrtFWParser
from app.collector.parsers.ticket_feed import TicketFeedParser
from app.collector.parsers.vyos_syslog import VyOSSyslogParser


class ParserRegistry:
    """Registering a new vendor parser requires only registry.register(MyParser())."""

    def __init__(self) -> None:
        self._parsers: Dict[str, BaseParser] = {}

    def register(self, parser: BaseParser) -> None:
        if not parser.parser_name:
            raise ValueError("Parser must define a non-empty parser_name")
        self._parsers[parser.parser_name] = parser

    def unregister(self, parser_name: str) -> None:
        self._parsers.pop(parser_name, None)

    def get(self, parser_name: str) -> Optional[BaseParser]:
        return self._parsers.get(parser_name)

    def list_parsers(self) -> List[Dict]:
        return [parser.metadata() for parser in self._parsers.values()]

    def resolve(self, envelope: RawEnvelope) -> BaseParser:
        for parser in self._parsers.values():
            if parser.can_parse(envelope):
                return parser
        raise ValueError(f"No registered parser supports source_type='{envelope.source_type}'")

    def parse_and_normalize(
        self,
        envelope: RawEnvelope,
        event_seq_nonce: str = "",
    ) -> NormalizedEvent:
        parser = self.resolve(envelope)
        signal: ParsedSignal = parser.parse(envelope)
        return normalize_signal(signal, received_at=envelope.received_at, event_seq_nonce=event_seq_nonce)


def build_default_registry() -> ParserRegistry:
    registry = ParserRegistry()
    parser_classes: List[Type[BaseParser]] = [
        VyOSSyslogParser,
        ConfigDiffParser,
        NetFlowIPFIXParser,
        FRRRoutingParser,
        OpenWrtFWParser,
        TicketFeedParser,
    ]
    for cls in parser_classes:
        registry.register(cls())
    return registry


default_registry = build_default_registry()
