"""Base notifier abstract interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from src import parse_bool

__all__ = [
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_RETRY_BACKOFF",
    "MAX_RETRY_BACKOFF",
    "BaseNotifier",
    "alerting_master_disabled",
    "build_no_redirect_opener",
    "is_retryable_http_error",
    "parse_bool",
    "retry_delay",
    "sanitize_url",
    "validate_http_url",
]

DEFAULT_MAX_RETRIES = 2
DEFAULT_RETRY_BACKOFF = 0.5
MAX_RETRY_BACKOFF = 5.0
_RETRYABLE_HTTP_CODES = frozenset({429, 500, 502, 503, 504})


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


def is_retryable_http_error(exc: BaseException) -> bool:
    """True for transient HTTP 429/5xx responses and socket/connection errors."""
    import urllib.error

    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in _RETRYABLE_HTTP_CODES
    return isinstance(exc, (urllib.error.URLError, OSError, TimeoutError))


def retry_delay(
    attempt: int, base_backoff: float, exc: BaseException | None = None
) -> float:
    """Compute bounded exponential backoff (honoring numeric Retry-After on HTTP 429)."""
    import urllib.error

    if isinstance(exc, urllib.error.HTTPError) and exc.code == 429 and exc.headers:
        raw_after = exc.headers.get("Retry-After")
        if raw_after is not None:
            try:
                return min(max(0.0, float(raw_after)), MAX_RETRY_BACKOFF)
            except ValueError:
                pass
    return min(max(0.0, base_backoff) * (2**attempt), MAX_RETRY_BACKOFF)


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
