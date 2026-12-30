from __future__ import annotations

import logging
import re
from typing import Any

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"kvc_enroll_[A-Za-z0-9_-]{8,}"),
    re.compile(r"kvc_key_[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s,\"']+"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]{12,}=*"),
    re.compile(
        r'(?i)(["\']?(?:api_key|signing_secret|enrollment_token|config_verification_key|secret|password|token)["\']?\s*[:=]\s*["\']?)([^"\'\s,}]+)'
    ),
)


class SecretRedactingFilter(logging.Filter):
    """Logging filter that guarantees collector secrets and bearer tokens are never written to logs."""

    def __init__(self) -> None:
        super().__init__()
        self._registered_secrets: set[str] = set()

    def register_secret(self, secret: str | None) -> None:
        if secret and len(secret.strip()) >= 8:
            self._registered_secrets.add(secret.strip())

    def redact_text(self, text: str) -> str:
        redacted = text
        for secret in list(self._registered_secrets):
            if secret in redacted:
                redacted = redacted.replace(secret, "[REDACTED]")
        for pattern in _SECRET_PATTERNS:
            if pattern.groups >= 2:
                redacted = pattern.sub(r"\1[REDACTED]", redacted)
            elif pattern.groups == 1:
                redacted = pattern.sub(r"\1[REDACTED]", redacted)
            else:
                redacted = pattern.sub("[REDACTED]", redacted)
        return redacted

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {k: self._redact_value(v) for k, v in value.items()}
        if isinstance(value, tuple):
            return tuple(self._redact_value(item) for item in value)
        if isinstance(value, list):
            return [self._redact_value(item) for item in value]
        return value

    def filter(self, record: logging.LogRecord) -> bool:
        if record.args:
            try:
                formatted = record.getMessage()
            except Exception:
                formatted = str(record.msg)
            record.msg = self.redact_text(formatted)
            record.args = None
        elif isinstance(record.msg, str):
            record.msg = self.redact_text(record.msg)
        if record.exc_text:
            record.exc_text = self.redact_text(record.exc_text)
        return True


def configure_collector_logging(level: str = "INFO") -> SecretRedactingFilter:
    """Configure stdout structured logging with mandatory secret redaction."""
    redactor = SecretRedactingFilter()
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
        root.addHandler(handler)
    for handler in root.handlers:
        handler.addFilter(redactor)
    # Silence noisy httpx/httpcore header logs
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    return redactor
