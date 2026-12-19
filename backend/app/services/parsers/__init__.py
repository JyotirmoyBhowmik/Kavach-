from __future__ import annotations

from app.core.errors import KavachError
from app.models.scan import ScannerType
from app.services.parsers.base import (
    ParsedAssetRef,
    ParsedFindingRecord,
    ParserErrorEntry,
    ParseResult,
    ScanParserPlugin,
)
from app.services.parsers.csv_parser import GenericCsvScanParser
from app.services.parsers.nessus_parser import NessusXmlScanParser
from app.services.parsers.nmap_parser import NmapXmlScanParser
from app.services.parsers.nuclei_parser import NucleiJsonScanParser
from app.services.parsers.sarif_parser import SarifScanParser
from app.services.parsers.trivy_parser import TrivyJsonScanParser


class ParserRegistry:
    """Open/closed registry mapping ScannerType to its ScanParserPlugin implementation."""

    def __init__(self) -> None:
        self._plugins: dict[ScannerType, ScanParserPlugin] = {}

    def register(self, plugin: ScanParserPlugin) -> None:
        self._plugins[plugin.scanner] = plugin

    def get(self, scanner: ScannerType) -> ScanParserPlugin:
        plugin = self._plugins.get(scanner)
        if plugin is None:
            raise KavachError(
                code="UNSUPPORTED_SCANNER",
                message=f"No parser plugin registered for scanner '{scanner.value}'.",
                status_code=422,
            )
        return plugin

    def supported_scanners(self) -> tuple[ScannerType, ...]:
        return tuple(self._plugins.keys())


def build_default_parser_registry() -> ParserRegistry:
    registry = ParserRegistry()
    registry.register(GenericCsvScanParser())
    registry.register(NessusXmlScanParser())
    registry.register(NmapXmlScanParser())
    registry.register(TrivyJsonScanParser())
    registry.register(NucleiJsonScanParser())
    registry.register(SarifScanParser())
    return registry


__all__ = [
    "GenericCsvScanParser",
    "NessusXmlScanParser",
    "NmapXmlScanParser",
    "NucleiJsonScanParser",
    "ParseResult",
    "ParsedAssetRef",
    "ParsedFindingRecord",
    "ParserErrorEntry",
    "ParserRegistry",
    "SarifScanParser",
    "ScanParserPlugin",
    "TrivyJsonScanParser",
    "build_default_parser_registry",
]
