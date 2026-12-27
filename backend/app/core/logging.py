import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict


SECRET_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(sk-[A-Za-z0-9\-_]{8,})", re.IGNORECASE),
    re.compile(r'("api_key"\s*:\s*")[^"]+(")', re.IGNORECASE),
    re.compile(r'("password"\s*:\s*")[^"]+(")', re.IGNORECASE),
    re.compile(r'("authorization"\s*:\s*")[^"]+(")', re.IGNORECASE),
]


def redact_secrets(text: str) -> str:
    if not isinstance(text, str):
        return str(text)
    redacted = text
    redacted = SECRET_PATTERNS[0].sub(r"\1[REDACTED]", redacted)
    redacted = SECRET_PATTERNS[1].sub("[REDACTED_KEY]", redacted)
    redacted = SECRET_PATTERNS[2].sub(r'\1[REDACTED]\2', redacted)
    redacted = SECRET_PATTERNS[3].sub(r'\1[REDACTED]\2', redacted)
    redacted = SECRET_PATTERNS[4].sub(r'\1[REDACTED]\2', redacted)
    return redacted


class StructuredJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))
        if hasattr(record, "extra_data") and isinstance(record.extra_data, dict):
            payload["context"] = record.extra_data
        return json.dumps(payload, default=str)


def configure_logging(debug: bool = False) -> None:
    root = logging.getLogger()
    if root.handlers:
        for h in list(root.handlers):
            root.removeHandler(h)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredJsonFormatter())
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if debug else logging.INFO)
    # Reduce noisy loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
