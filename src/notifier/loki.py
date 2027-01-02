"""Direct Grafana Loki push exporter using stdlib urllib.request (zero Fluent Bit/Logstash)."""

from __future__ import annotations

import base64
import json
import logging
import os
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from src.events import TopologyEvent
from src.notifier.base import (
    DEFAULT_MAX_RETRIES,
    DEFAULT_RETRY_BACKOFF,
    MAX_RETRY_BACKOFF,
    build_no_redirect_opener,
    is_retryable_http_error,
    parse_bool,
    retry_delay,
    sanitize_url,
    validate_http_url,
)

logger = logging.getLogger("ospf_tracker.notifier.loki")


@dataclass
class LokiConfig:
    """Configuration for pushing events to Grafana Loki ``/loki/api/v1/push``."""

    enabled: bool = False
    url: str = ""
    job: str = "ospf-topoviz"
    asn: str = "0"
    watcher_name: str = "ospf-topoviz"
    tenant_id: str = ""
    username: str = ""
    password: str = ""
    bearer_token: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    timeout: float = 10.0
    max_retries: int = DEFAULT_MAX_RETRIES
    retry_backoff: float = DEFAULT_RETRY_BACKOFF

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> LokiConfig:
        data = data or {}
        url = str(
            data.get("url") or os.environ.get("OSPF_MONITOR_LOKI_URL") or ""
        ).strip()
        username = str(
            data.get("username") or os.environ.get("OSPF_MONITOR_LOKI_USERNAME") or ""
        ).strip()
        password = str(
            data.get("password") or os.environ.get("OSPF_MONITOR_LOKI_PASSWORD") or ""
        ).strip()
        bearer_token = str(
            data.get("bearer_token") or os.environ.get("OSPF_MONITOR_LOKI_TOKEN") or ""
        ).strip()
        headers = {str(k): str(v) for k, v in (data.get("headers") or {}).items()}
        return cls(
            enabled=parse_bool(data.get("enabled"), False),
            url=url,
            job=str(data.get("job") or "ospf-topoviz"),
            asn=str(data.get("asn") or "0"),
            watcher_name=str(data.get("watcher_name") or "ospf-topoviz"),
            tenant_id=str(data.get("tenant_id") or ""),
            username=username,
            password=password,
            bearer_token=bearer_token,
            headers=headers,
            timeout=float(data.get("timeout", 10.0)),
            max_retries=max(
                0, min(int(data.get("max_retries", DEFAULT_MAX_RETRIES)), 5)
            ),
            retry_backoff=max(
                0.0,
                min(
                    float(data.get("retry_backoff", DEFAULT_RETRY_BACKOFF)),
                    MAX_RETRY_BACKOFF,
                ),
            ),
        )


class LokiExporter:
    """Push normalized OSPF topology events directly into Grafana Loki."""

    def __init__(self, config: LokiConfig) -> None:
        self.config = config

    def _sanitize_error(self, value: Any) -> str:
        text = sanitize_url(value)
        for secret in (self.config.bearer_token, self.config.password):
            if secret:
                text = text.replace(secret, "[REDACTED]")
        return text

    @staticmethod
    def _ns_timestamp(iso_ts: str) -> str:
        try:
            dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        except ValueError:
            dt = datetime.now(UTC)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        delta = dt.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
        return str(
            (delta.days * 86_400 + delta.seconds) * 1_000_000_000
            + delta.microseconds * 1_000
        )

    def build_payload(self, events: Sequence[TopologyEvent]) -> dict[str, Any]:
        """Build Loki HTTP push JSON ``{"streams": [...]}`` compatible with ospfwatcher dashboards."""
        grouped: dict[tuple[tuple[str, str], ...], list[list[str]]] = {}
        for ev in events:
            stream_labels = {
                "job": self.config.job,
                "event_name": ev.event_name,
                "event_status": ev.object_status,
                "area_num": ev.area or "0.0.0.0",
                "asn": str(self.config.asn),
                "watcher_name": self.config.watcher_name,
                "severity": ev.severity,
            }
            key = tuple(sorted(stream_labels.items()))
            line = json.dumps(ev.to_dict(), ensure_ascii=False, default=str)
            grouped.setdefault(key, []).append([self._ns_timestamp(ev.timestamp), line])
        return {
            "streams": [
                {
                    "stream": dict(labels),
                    "values": sorted(vals, key=lambda pair: int(pair[0])),
                }
                for labels, vals in grouped.items()
            ]
        }

    def export_events(self, events: Sequence[TopologyEvent]) -> bool:
        """Push events to Loki; returns True if delivered cleanly."""
        if not self.config.enabled or not self.config.url or not events:
            return False
        if not validate_http_url(self.config.url):
            logger.warning(
                "Grafana Loki push rejected invalid URL: %s",
                self._sanitize_error(self.config.url),
            )
            return False
        payload = self.build_payload(events)
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            **self.config.headers,
        }
        lower_keys = {k.lower() for k in headers}
        if self.config.tenant_id and "x-scope-orgid" not in lower_keys:
            headers["X-Scope-OrgID"] = self.config.tenant_id
        if "authorization" not in lower_keys:
            if self.config.bearer_token:
                headers["Authorization"] = f"Bearer {self.config.bearer_token}"
            elif self.config.username or self.config.password:
                raw = f"{self.config.username}:{self.config.password}".encode()
                token = base64.b64encode(raw).decode("ascii")
                headers["Authorization"] = f"Basic {token}"
        opener = build_no_redirect_opener()
        max_attempts = max(0, int(self.config.max_retries)) + 1
        for attempt in range(max_attempts):
            req = urllib.request.Request(
                self.config.url, data=body, headers=headers, method="POST"
            )
            try:
                with opener.open(req, timeout=self.config.timeout) as resp:
                    status = getattr(resp, "status", 200)
                    if 200 <= status < 300:
                        return True
                    if (
                        status in (429, 500, 502, 503, 504)
                        and attempt + 1 < max_attempts
                    ):
                        delay = retry_delay(attempt, self.config.retry_backoff)
                        if delay > 0:
                            time.sleep(delay)
                        continue
                    logger.warning("Grafana Loki push returned HTTP %s", status)
                    return False
            except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
                if is_retryable_http_error(exc) and attempt + 1 < max_attempts:
                    delay = retry_delay(attempt, self.config.retry_backoff, exc)
                    if delay > 0:
                        time.sleep(delay)
                    continue
                logger.warning(
                    "Grafana Loki push failed: %s", self._sanitize_error(exc)
                )
                return False
        return False
