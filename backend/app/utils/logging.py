"""Structured logging with automatic AWS secret/credential redaction."""

from __future__ import annotations

import logging
import re
import sys
from typing import Any


_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # AWS Access Key IDs (AKIA..., ASIA...)
    (re.compile(r"\b(AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b"), r"\1****************"),
    # AWS Secret Access Key / Session Token assignments
    (
        re.compile(
            r"(?i)(aws_secret_access_key|secret_access_key|secretaccesskey|"
            r"aws_session_token|session_token|sessiontoken|api_key|x-api-key|"
            r"authorization|password)\s*[:=]\s*['\"]?([^\s'\",;}]+)['\"]?"
        ),
        r"\1=[REDACTED]",
    ),
    # Bearer tokens
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
]


def redact_secrets(text: str) -> str:
    """Redact potential credentials, tokens, and API keys from text."""
    result = text
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


class SecretRedactionFilter(logging.Filter):
    """Logging filter that strips sensitive tokens before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        redacted = redact_secrets(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger with secret redaction and clean formatting."""
    log_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
        )
    )
    handler.addFilter(SecretRedactionFilter())

    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)
    root_logger.handlers.clear()
    root_logger.addHandler(handler)

    # Reduce noisy third-party logs
    logging.getLogger("botocore").setLevel(logging.WARNING)
    logging.getLogger("boto3").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)


def mask_sensitive_dict(data: Any) -> Any:
    """Recursively mask sensitive fields in evidence dictionaries for reports/API."""
    sensitive_keys = {
        "aws_secret_access_key",
        "secret_access_key",
        "secretaccesskey",
        "aws_session_token",
        "session_token",
        "sessiontoken",
        "password",
        "api_key",
        "x-api-key",
        "private_key",
        "secret",
        "token",
        "authorization",
    }
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for key, value in data.items():
            key_lower = str(key).lower()
            if key_lower in sensitive_keys:
                sanitized[key] = "[REDACTED]"
            elif key_lower in {"access_key_id", "accesskeyid"} and isinstance(value, str) and len(value) > 8:
                sanitized[key] = f"{value[:4]}************{value[-4:]}"
            else:
                sanitized[key] = mask_sensitive_dict(value)
        return sanitized
    if isinstance(data, list):
        return [mask_sensitive_dict(item) for item in data]
    if isinstance(data, str):
        return redact_secrets(data)
    return data
