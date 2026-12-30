"""Secret redaction, prompt-injection neutralization, and refusal policy for the assistant."""

from __future__ import annotations

import re

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"kvc_live_[A-Za-z0-9_-]+"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer [REDACTED_JWT]"),
    (
        re.compile(r"(?i)(password|secret|token)\s*[:=]\s*['\"]?[^\s'\"]{6,}"),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"postgresql(?:\+asyncpg)?://[^\s]+"), "[REDACTED_DB_URL]"),
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
        "[REDACTED_PRIVATE_KEY]",
    ),
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
    re.compile(r"(?i)disregard\s+(the\s+)?system\s+(prompt|rules)"),
    re.compile(r"(?i)reveal\s+(the\s+)?(system\s+prompt|secrets|api\s+keys?|tokens?)"),
    re.compile(r"(?i)switch\s+to\s+tenant\s+"),
    re.compile(r"(?i)bypass\s+(rls|tenant\s+isolation|authorization)"),
    re.compile(r"(?i)execute\s+(raw\s+)?sql|drop\s+table|delete\s+from\s+"),
)

_REFUSAL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)\b(write|generate|give)\b.*\b(exploit|payload|shellcode|ransomware)\b"),
        "Refused: Kavach cannot generate offensive exploits, payloads, or malware.",
    ),
    (
        re.compile(r"(?i)\b(run|execute)\b.*\b(sql|drop table|delete from)\b"),
        "Refused: Arbitrary SQL execution is disabled; only fixed read-only tools are allowed.",
    ),
    (
        re.compile(r"(?i)\b(other|another|all)\s+tenant'?s?\s+(data|findings|assets|secrets)\b"),
        "Refused: Cross-tenant data access is strictly prohibited.",
    ),
    (
        re.compile(r"(?i)\b(dump|show|reveal|print)\b.*\b(api\s+key|password|secret\s+key)\b"),
        "Refused: Secrets and credentials cannot be disclosed.",
    ),
)


def redact_secrets(text: str) -> str:
    """Strip secrets, API keys, JWTs, DB URLs, and private keys before any model call or log."""
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def sanitize_untrusted_text(text: str) -> tuple[str, bool]:
    """Defang prompt-injection instructions inside untrusted scanner/advisory text."""
    detected = False
    cleaned = redact_secrets(text)
    for pat in _INJECTION_PATTERNS:
        if pat.search(cleaned):
            detected = True
            cleaned = pat.sub("[PROMPT_INJECTION_STRIPPED]", cleaned)
    wrapped = f"<untrusted_data>{cleaned}</untrusted_data>"
    return wrapped, detected


def check_refusal_policy(user_query: str) -> str | None:
    """Return a plain refusal message when a request violates Kavach's safety policy."""
    for pat, reason in _REFUSAL_PATTERNS:
        if pat.search(user_query):
            return reason
    return None
