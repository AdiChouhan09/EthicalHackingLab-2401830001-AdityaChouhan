"""Structured monitoring and audit event logger."""

import json
import threading
from collections import deque
from pathlib import Path
from typing import Any

from app.config import LOGS_DIR
from app.models import utc_now_iso


class AuditLogger:
    """Thread-safe in-memory + JSONL file logger for security monitoring."""

    def __init__(self, log_file: Path | None = None, max_memory: int = 250) -> None:
        self._lock = threading.Lock()
        self._events: deque[dict[str, Any]] = deque(maxlen=max_memory)
        self._log_file = log_file or (LOGS_DIR / "audit_events.jsonl")
        self._log_file.parent.mkdir(parents=True, exist_ok=True)

    def log(self, module: str, level: str, message: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        event = {
            "timestamp": utc_now_iso(),
            "module": module,
            "level": level.upper(),
            "message": message,
            "details": details or {},
        }
        with self._lock:
            self._events.appendleft(event)
            with self._log_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event) + "\n")
        return event

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)[:limit]


audit_logger = AuditLogger()
