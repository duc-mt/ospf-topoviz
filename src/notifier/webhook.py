"""Webhook notifier supporting Generic JSON, Slack Block Kit, MS Teams, and Discord."""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from src import __version__
from src.events import TopologyEvent
from src.notifier.base import (
    DEFAULT_MAX_RETRIES,
    DEFAULT_RETRY_BACKOFF,
    MAX_RETRY_BACKOFF,
    BaseNotifier,
    build_no_redirect_opener,
    is_retryable_http_error,
    parse_bool,
    retry_delay,
    sanitize_url,
    validate_http_url,
)
from src.notifier.telegram import SEVERITY_LEVELS

logger = logging.getLogger("ospf_tracker.notifier.webhook")

_DISCORD_MAX_CONTENT = 2000
_SLACK_MAX_SECTION = 3000
_TEAMS_MAX_MESSAGE = 4000


def _escape_slack_mrkdwn(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _truncate_plain(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[: max(limit, 0)]
    return text[: limit - 3] + "..."


def _fit_slack_section(title: str, tag: str, message: str, limit: int) -> str:
    esc_title = _escape_slack_mrkdwn(title)
    prefix = f"*{esc_title}* (`{tag}`)\n"
    full = prefix + _escape_slack_mrkdwn(message)
    if len(full) <= limit:
        return full
    lo, hi = 0, len(message)
    best = _truncate_plain(prefix, limit)
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = prefix + _escape_slack_mrkdwn(message[:mid]) + "..."
        if len(candidate) <= limit:
            best = candidate
            lo = mid + 1
        else:
            hi = mid - 1
    return best


@dataclass
class WebhookConfig:
    """Configuration for a webhook alert sink."""

    name: str = "webhook"
    enabled: bool = False
    url: str = ""
    format: str = "generic"  # generic | slack | teams | teams_legacy | discord
    min_severity: str = "warning"
    events: list[str] = field(default_factory=list)
    timeout: float = 10.0
    headers: dict[str, str] = field(default_factory=dict)
    max_retries: int = DEFAULT_MAX_RETRIES
    retry_backoff: float = DEFAULT_RETRY_BACKOFF

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any] | None,
        *,
        allow_env_fallback: bool = True,
    ) -> WebhookConfig:
        """Build from a YAML mapping with optional env fallback."""
        data = data or {}
        url = str(data.get("url") or "").strip()
        if not url and data.get("url_env"):
            url = os.environ.get(str(data["url_env"]).strip(), "").strip()
        elif not url and allow_env_fallback:
            url = os.environ.get("OSPF_MONITOR_WEBHOOK_URL", "").strip()
        fmt = str(data.get("format") or "generic").strip().lower()
        if fmt not in ("generic", "slack", "teams", "teams_legacy", "discord"):
            fmt = "generic"
        sev = str(data.get("min_severity") or "warning").strip().lower()
        if sev not in SEVERITY_LEVELS:
            sev = "warning"
        return cls(
            name=str(data.get("name") or "webhook"),
            enabled=parse_bool(data.get("enabled"), False),
            url=url,
            format=fmt,
            min_severity=sev,
            events=[str(e) for e in (data.get("events") or ())],
            timeout=float(data.get("timeout", 10.0)),
            headers={str(k): str(v) for k, v in (data.get("headers") or {}).items()},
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


class WebhookNotifier(BaseNotifier):
    """HTTP JSON webhook notifier using Python standard library ``urllib.request``."""

    def __init__(self, config: WebhookConfig) -> None:
        self.config = config

    def matches_events(
        self, events: Sequence[TopologyEvent], *, level: str = "warning"
    ) -> bool:
        """True if this webhook subscribes to any emitted event, has no filter, or receives a critical alert with no events."""
        if not self.config.events:
            return True
        if not events:
            return level.lower() == "critical"
        wanted = set(self.config.events)
        return any(ev.event_type in wanted for ev in events)

    def format_payload(
        self,
        title: str,
        message: str,
        level: str = "warning",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Format an alert into Slack, Teams, Discord, or generic JSON payload."""
        sev = level.lower()
        tag = level.upper()
        fmt = self.config.format
        if fmt == "slack":
            esc_title = _escape_slack_mrkdwn(title)
            return {
                "text": _truncate_plain(f"*{esc_title}* [{tag}]", _SLACK_MAX_SECTION),
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": _fit_slack_section(
                                title, tag, message, _SLACK_MAX_SECTION
                            ),
                        },
                    }
                ],
            }
        if fmt == "teams":
            accent = (
                "Attention"
                if sev == "critical"
                else ("Warning" if sev == "warning" else "Good")
            )
            return {
                "type": "message",
                "attachments": [
                    {
                        "contentType": "application/vnd.microsoft.card.adaptive",
                        "contentUrl": None,
                        "content": {
                            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                            "type": "AdaptiveCard",
                            "version": "1.4",
                            "body": [
                                {
                                    "type": "TextBlock",
                                    "text": _truncate_plain(f"[{tag}] {title}", 300),
                                    "weight": "Bolder",
                                    "size": "Medium",
                                    "color": accent,
                                    "wrap": True,
                                },
                                {
                                    "type": "TextBlock",
                                    "text": _truncate_plain(
                                        message, _TEAMS_MAX_MESSAGE
                                    ),
                                    "wrap": True,
                                },
                            ],
                        },
                    }
                ],
            }
        if fmt == "teams_legacy":
            color = (
                "E74C3C"
                if sev == "critical"
                else ("E67E22" if sev == "warning" else "2ECC71")
            )
            return {
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "summary": title,
                "themeColor": color,
                "title": f"[{tag}] {title}",
                "text": message,
            }
        if fmt == "discord":
            return {
                "content": _truncate_plain(
                    f"**[{tag}] {title}**\n{message}", _DISCORD_MAX_CONTENT
                )
            }
        return {
            "title": title,
            "message": message,
            "level": sev,
            "metadata": metadata or {},
        }

    def send_alert(
        self,
        title: str,
        message: str,
        level: str = "warning",
        attachment_path: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """Deliver alert via HTTP POST; returns False if disabled, filtered, or failed."""
        _ = attachment_path
        if not self.config.enabled or not self.config.url:
            return False
        if not validate_http_url(self.config.url):
            logger.warning(
                "Webhook '%s' rejected invalid URL: %s",
                self.config.name,
                sanitize_url(self.config.url),
            )
            return False
        lvl_rank = SEVERITY_LEVELS.get(level.lower(), 1)
        min_rank = SEVERITY_LEVELS.get(self.config.min_severity.lower(), 1)
        if lvl_rank < min_rank:
            return False

        body = json.dumps(
            self.format_payload(title, message, level, metadata), default=str
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            **self.config.headers,
        }
        if not any(k.lower() == "user-agent" for k in headers):
            headers["User-Agent"] = f"ospf-topoviz/{__version__}"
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
                    logger.warning(
                        "Webhook '%s' returned HTTP %s",
                        self.config.name,
                        status,
                    )
                    return False
            except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
                if is_retryable_http_error(exc) and attempt + 1 < max_attempts:
                    delay = retry_delay(attempt, self.config.retry_backoff, exc)
                    if delay > 0:
                        time.sleep(delay)
                    continue
                logger.warning(
                    "Webhook '%s' delivery failed: %s",
                    self.config.name,
                    sanitize_url(exc),
                )
                return False
        return False
