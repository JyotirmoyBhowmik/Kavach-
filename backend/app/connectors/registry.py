from __future__ import annotations

from app.connectors.aws_inspector import AwsInspectorConnector
from app.connectors.base import BaseConnector, ConnectorDescriptor
from app.connectors.crowdstrike_falcon import CrowdStrikeFalconConnector
from app.connectors.fake import FakeConnector
from app.connectors.generic import GenericConnector
from app.connectors.microsoft_defender import MicrosoftDefenderConnector
from app.connectors.tenable import TenableConnector
from app.core.config import get_settings
from app.core.errors import ConnectorError, ErrorCode

_CONNECTOR_REGISTRY: dict[str, type[BaseConnector]] = {
    AwsInspectorConnector.connector_type: AwsInspectorConnector,
    CrowdStrikeFalconConnector.connector_type: CrowdStrikeFalconConnector,
    FakeConnector.connector_type: FakeConnector,
    GenericConnector.connector_type: GenericConnector,
    MicrosoftDefenderConnector.connector_type: MicrosoftDefenderConnector,
    TenableConnector.connector_type: TenableConnector,
}


def _is_connector_enabled(key: str, connector_cls: type[BaseConnector]) -> bool:
    if connector_cls is FakeConnector or key == FakeConnector.connector_type:
        return get_settings().app_env != "production"
    return True


def register_connector(connector_cls: type[BaseConnector]) -> None:
    """Register a BaseConnector implementation by its canonical ``connector_type``."""
    key = connector_cls.connector_type.strip().lower()
    if not key:
        raise ValueError("Connector class must define a non-empty connector_type.")
    _CONNECTOR_REGISTRY[key] = connector_cls


def get_connector_instance(connector_type: str) -> BaseConnector:
    """Instantiate a registered connector implementation or raise UNSUPPORTED_CONNECTOR_TYPE."""
    key = connector_type.strip().lower()
    connector_cls = _CONNECTOR_REGISTRY.get(key)
    if connector_cls is None or not _is_connector_enabled(key, connector_cls):
        supported = ", ".join(
            sorted(
                name
                for name, cls in _CONNECTOR_REGISTRY.items()
                if _is_connector_enabled(name, cls)
            )
        )
        raise ConnectorError(
            f"Unsupported connector type '{connector_type}'. Supported types: {supported}.",
            code=ErrorCode.UNSUPPORTED_CONNECTOR_TYPE,
            status_code=400,
        )
    return connector_cls()


def list_supported_connectors() -> list[ConnectorDescriptor]:
    """Return metadata descriptors for all active connector implementations."""
    return [
        cls.descriptor()
        for name, cls in sorted(_CONNECTOR_REGISTRY.items())
        if _is_connector_enabled(name, cls)
    ]
