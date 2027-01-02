"""JSON Lines (events.jsonl) file exporter for normalized OSPF topology events."""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src import DEFAULT_JSONL_BACKUPS, DEFAULT_JSONL_MAX_BYTES, append_jsonl_locked
from src.events import TopologyEvent
from src.notifier.base import parse_bool

logger = logging.getLogger("ospf_tracker.notifier.event_log")


@dataclass
class EventLogConfig:
    """Configuration for appending events to a JSONL log file."""

    enabled: bool = False
    path: Path = Path("data/events.jsonl")
    max_bytes: int = DEFAULT_JSONL_MAX_BYTES
    backup_count: int = DEFAULT_JSONL_BACKUPS

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> EventLogConfig:
        data = data or {}
        return cls(
            enabled=parse_bool(data.get("enabled"), False),
            path=Path(data.get("path") or "data/events.jsonl"),
            max_bytes=max(0, int(data.get("max_bytes", DEFAULT_JSONL_MAX_BYTES))),
            backup_count=max(0, int(data.get("backup_count", DEFAULT_JSONL_BACKUPS))),
        )


class EventLogExporter:
    """Append normalized ``TopologyEvent`` entries as JSON lines."""

    def __init__(self, config: EventLogConfig) -> None:
        self.config = config

    def export_events(self, events: Sequence[TopologyEvent]) -> int:
        """Append events to ``self.config.path`` and return the number of lines written."""
        if not self.config.enabled or not events:
            return 0
        try:
            lines = [
                json.dumps(ev.to_dict(), ensure_ascii=False, default=str)
                for ev in events
            ]
            return append_jsonl_locked(
                self.config.path,
                lines,
                max_bytes=self.config.max_bytes,
                backup_count=self.config.backup_count,
            )
        except OSError as exc:
            logger.warning("Could not write events to %s: %s", self.config.path, exc)
            return 0
