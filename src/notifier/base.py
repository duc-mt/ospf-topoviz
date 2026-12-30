"""Base notifier abstract interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from src import parse_bool

__all__ = [
    "BaseNotifier",
    "alerting_master_disabled",
    "build_no_redirect_opener",
    "parse_bool",
    "sanitize_url",
    "validate_http_url",
]


class BaseNotifier(ABC):
    """Abstract base class for notification dispatchers."""

    @abstractmethod
    def send_alert(
        self,
        title: str,
        message: str,
        level: str = "warning",
        attachment_path: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """Dispatch an alert message.

        Args:
            title: Short alert title/headline.
            message: Informational details or event summary.
            level: Severity ("info", "warning", or "critical").
            attachment_path: Optional path to an image or file on disk.
            metadata: Optional dictionary with extra context (device, timestamps, etc.).

        Returns:
            True if delivered successfully, False if skipped, rate-limited, or failed.
        """


def alerting_master_disabled(alerting: dict[str, Any]) -> bool:
    """True when ``alerting.enabled`` is explicitly set to a falsy value."""
    return (
        "enabled" in alerting
        and alerting["enabled"] is not None
        and not parse_bool(alerting["enabled"], True)
    )


def sanitize_url(value: Any) -> str:
    """Redact embedded URL userinfo credentials before logging."""
    import re

    return re.sub(
        r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@",
        r"\1[REDACTED]@",
        str(value),
    )


def validate_http_url(url: str) -> bool:
    """True only for well-formed http/https URLs with a hostname and no control chars."""
    from urllib.parse import urlsplit

    if not url or any(ch in url for ch in ("\r", "\n", "\x00")):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)


class _NoRedirectHandler:
    """Mixin factory creating an HTTPRedirectHandler that blocks all HTTP redirects."""

    @staticmethod
    def make_handler() -> Any:
        import urllib.error
        import urllib.request

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def http_error_302(
                self, req: Any, fp: Any, code: int, msg: Any, headers: Any
            ) -> Any:
                raise urllib.error.HTTPError(
                    req.full_url, code, f"HTTP {code} redirect blocked", headers, fp
                )

            http_error_301 = http_error_303 = http_error_307 = http_error_308 = (
                http_error_302
            )

        return NoRedirect()


def build_no_redirect_opener() -> Any:
    """Build a ``urllib.request.OpenerDirector`` that never follows HTTP redirects."""
    import urllib.request

    return urllib.request.build_opener(_NoRedirectHandler.make_handler())
