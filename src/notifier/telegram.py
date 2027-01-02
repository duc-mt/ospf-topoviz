"""Production-grade Telegram notification dispatcher."""

from __future__ import annotations

import contextlib
import hashlib
import html
import io
import json
import logging
import mimetypes
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.notifier.base import BaseNotifier, sanitize_url

logger = logging.getLogger("ospf_tracker.notifier.telegram")

SEVERITY_LEVELS = {"info": 0, "warning": 1, "critical": 2}
SEVERITY_ICONS = {
    "info": "🟢 [INFO]",
    "warning": "🟡 [WARNING]",
    "critical": "🔴 [CRITICAL]",
}


@dataclass
class TelegramConfig:
    """Telegram configuration parameters."""

    enabled: bool = False
    bot_token: str = ""
    chat_id: str | int = ""
    thread_id: int | None = None
    min_severity: str = "warning"
    cooldown_seconds: int = 300
    silent: bool = False
    send_image: bool = True
    proxy: str | None = None
    cooldown_state_path: str | Path | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> TelegramConfig:
        """Create configuration from dictionary with environment variable fallback."""
        data = data or {}

        def _env_or_val(env_key: str, val: Any, default: Any = None) -> Any:
            env_val = os.getenv(env_key)
            if env_val is not None and env_val.strip() != "":
                return env_val
            if val is not None:
                return val
            return default

        enabled_raw = _env_or_val("TELEGRAM_ENABLED", data.get("enabled"), False)
        if isinstance(enabled_raw, str):
            enabled = enabled_raw.strip().lower() in ("true", "1", "yes", "on")
        else:
            enabled = bool(enabled_raw)

        bot_token = str(
            _env_or_val("TELEGRAM_BOT_TOKEN", data.get("bot_token"), "")
        ).strip()
        chat_id_val = _env_or_val("TELEGRAM_CHAT_ID", data.get("chat_id"), "")
        chat_id = str(chat_id_val).strip() if chat_id_val != "" else ""

        thread_id_val = _env_or_val("TELEGRAM_MESSAGE_THREAD_ID", data.get("thread_id"))
        thread_id: int | None = None
        if thread_id_val is not None and str(thread_id_val).strip() != "":
            try:
                thread_id = int(thread_id_val)
            except ValueError:
                logger.warning(
                    "Invalid Telegram thread_id '%s'; ignoring", thread_id_val
                )

        min_severity = str(
            _env_or_val("TELEGRAM_MIN_SEVERITY", data.get("min_severity"), "warning")
        ).lower()
        if min_severity not in SEVERITY_LEVELS:
            min_severity = "warning"

        cooldown_raw = _env_or_val(
            "TELEGRAM_COOLDOWN_SECONDS", data.get("cooldown_seconds"), 300
        )
        try:
            cooldown_seconds = int(cooldown_raw)
        except ValueError:
            cooldown_seconds = 300

        silent_raw = _env_or_val("TELEGRAM_SILENT", data.get("silent"), False)
        silent = (
            silent_raw.strip().lower() in ("true", "1", "yes", "on")
            if isinstance(silent_raw, str)
            else bool(silent_raw)
        )

        send_image_raw = _env_or_val(
            "TELEGRAM_SEND_IMAGE", data.get("send_image"), True
        )
        send_image = (
            send_image_raw.strip().lower() in ("true", "1", "yes", "on")
            if isinstance(send_image_raw, str)
            else bool(send_image_raw)
        )

        proxy_val = _env_or_val("TELEGRAM_PROXY_URL", data.get("proxy"))
        proxy = str(proxy_val).strip() if proxy_val else None

        cooldown_path_val = _env_or_val(
            "TELEGRAM_COOLDOWN_STATE_PATH", data.get("cooldown_state_path")
        )
        cooldown_state_path: Path | None = (
            Path(str(cooldown_path_val).strip())
            if cooldown_path_val and str(cooldown_path_val).strip()
            else None
        )

        return cls(
            enabled=enabled,
            bot_token=bot_token,
            chat_id=chat_id,
            thread_id=thread_id,
            min_severity=min_severity,
            cooldown_seconds=cooldown_seconds,
            silent=silent,
            send_image=send_image,
            proxy=proxy,
            cooldown_state_path=cooldown_state_path,
        )


class TelegramNotifier(BaseNotifier):
    """Non-blocking, resilient Telegram notification client."""

    def __init__(self, config: TelegramConfig | None = None) -> None:
        self.config = config or TelegramConfig()
        self._cooldown_cache: dict[str, float] = {}
        self._cooldown_lock = threading.Lock()

    def _mask_token(self, token: str) -> str:
        if not token:
            return ""
        if len(token) <= 8:
            return "***"
        return f"{token[:4]}...{token[-4:]}"

    def _sanitize(self, value: Any) -> str:
        """Redact bot tokens and proxy credentials from any log or error string."""
        text = str(value)
        token = self.config.bot_token
        if token:
            text = text.replace(token, "[REDACTED]")
            quoted = urllib.parse.quote(token, safe="")
            if quoted != token:
                text = text.replace(quoted, "[REDACTED]")
        proxy = self.config.proxy
        if proxy:
            text = text.replace(proxy, sanitize_url(proxy))
            try:
                parsed = urllib.parse.urlsplit(proxy)
            except ValueError:
                parsed = None
            if parsed and parsed.password:
                text = text.replace(parsed.password, "[REDACTED]")
                quoted_pw = urllib.parse.quote(parsed.password, safe="")
                if quoted_pw != parsed.password:
                    text = text.replace(quoted_pw, "[REDACTED]")
        text = re.sub(r"bot\d+:[A-Za-z0-9_-]+", "bot[REDACTED]", text)
        return sanitize_url(text)

    @staticmethod
    def _extract_target(metadata: dict[str, Any] | None) -> str:
        if metadata:
            for key in ("target", "device", "router", "source"):
                if key in metadata:
                    return str(metadata[key])
        return "N/A"

    def _cooldown_key(
        self,
        level: str,
        title: str,
        message: str,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        if metadata and metadata.get("cooldown_key"):
            sig = f"{level.lower()}:{title}:{metadata['cooldown_key']}"
        else:
            target = self._extract_target(metadata)
            sig = f"{level.lower()}:{title}:{target}:{message}"
        return hashlib.sha256(sig.encode("utf-8")).hexdigest()

    def _load_persisted_cooldowns(self, path: Path) -> dict[str, float]:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        result: dict[str, float] = {}
        for k, v in raw.items():
            if isinstance(k, str) and isinstance(v, (int, float)):
                result[k] = float(v)
        return result

    def _save_persisted_cooldowns(self, path: Path, entries: dict[str, float]) -> None:
        tmp = path.parent / f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(entries, sort_keys=True), encoding="utf-8")
            os.replace(tmp, path)
        except OSError as exc:
            logger.debug("Could not persist Telegram cooldown state: %s", exc)
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)

    def _is_rate_limited(self, key: str) -> bool:
        cooldown = self.config.cooldown_seconds
        if cooldown <= 0:
            return False
        now_mono = time.monotonic()
        with self._cooldown_lock:
            last_sent = self._cooldown_cache.get(key)
            if last_sent is not None and (now_mono - last_sent) < cooldown:
                return True
            if self.config.cooldown_state_path is not None:
                path = Path(self.config.cooldown_state_path)
                persisted = self._load_persisted_cooldowns(path)
                saved_epoch = persisted.get(key)
                if saved_epoch is not None:
                    remaining = cooldown - (time.time() - saved_epoch)
                    if 0 < remaining <= cooldown:
                        self._cooldown_cache[key] = now_mono - (cooldown - remaining)
                        return True
        return False

    def _record_sent(self, key: str) -> None:
        cooldown = self.config.cooldown_seconds
        if cooldown <= 0:
            return
        now_mono = time.monotonic()
        now_wall = time.time()
        with self._cooldown_lock:
            self._cooldown_cache[key] = now_mono
            if len(self._cooldown_cache) > 256:
                expiry_mono = now_mono - cooldown
                self._cooldown_cache = {
                    k: v for k, v in self._cooldown_cache.items() if v >= expiry_mono
                }
            if self.config.cooldown_state_path is not None:
                path = Path(self.config.cooldown_state_path)
                persisted = self._load_persisted_cooldowns(path)
                expiry_wall = now_wall - cooldown
                persisted = {
                    k: v for k, v in persisted.items() if expiry_wall <= v <= now_wall
                }
                persisted[key] = now_wall
                self._save_persisted_cooldowns(path, persisted)

    def _build_html_text(
        self,
        title: str,
        message: str,
        level: str,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        icon = SEVERITY_ICONS.get(level.lower(), "ℹ️ [EVENT]")
        now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

        target = self._extract_target(metadata)
        footer = (metadata.get("footer") or metadata.get("hint")) if metadata else None

        lines = [
            f"<b>{icon} {html.escape(title)}</b>",
            "━━━━━━━━━━━━━━━━━━━━━━━━━━",
            f"• <b>Time:</b> {html.escape(now_str)}",
            f"• <b>Target:</b> <code>{html.escape(target)}</code>",
            f"• <b>Severity:</b> {html.escape(level.upper())}",
            f"• <b>Event:</b> {html.escape(message)}",
        ]
        if footer:
            lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━")
            lines.append(f"<i>{html.escape(str(footer))}</i>")

        return "\n".join(lines)

    def _build_bounded_html_text(
        self,
        title: str,
        message: str,
        level: str,
        metadata: dict[str, Any] | None = None,
        *,
        max_length: int = 1024,
        overflow_note: str = "",
    ) -> str:
        """Build Telegram HTML truncated on plain text so tags and entities are never sliced."""
        full = self._build_html_text(title, message, level, metadata) + overflow_note
        if len(full) <= max_length:
            return full

        suffix = "... [truncated]"
        meta_copy = dict(metadata) if metadata else None

        def _fit_message(cur_meta: dict[str, Any] | None, suf: str) -> str | None:
            empty = self._build_html_text(title, suf, level, cur_meta) + overflow_note
            if len(empty) > max_length:
                return None
            lo, hi = 0, len(message)
            best = empty
            while lo <= hi:
                mid = (lo + hi) // 2
                cand = (
                    self._build_html_text(title, message[:mid] + suf, level, cur_meta)
                    + overflow_note
                )
                if len(cand) <= max_length:
                    best = cand
                    lo = mid + 1
                else:
                    hi = mid - 1
            return best

        fitted = _fit_message(meta_copy, suffix)
        if fitted is not None:
            return fitted

        if meta_copy:
            meta_copy.pop("footer", None)
            meta_copy.pop("hint", None)
            fitted = _fit_message(meta_copy, suffix)
            if fitted is not None:
                return fitted

        # Fall back to truncating target and title before HTML escaping.
        cur_target = self._extract_target(meta_copy)
        cur_title = title
        for _ in range(2):
            lo, hi = 0, len(cur_target)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                cand = (
                    self._build_html_text(
                        cur_title, "", level, {"target": cur_target[:mid]}
                    )
                    + overflow_note
                )
                if len(cand) <= max_length:
                    lo = mid
                else:
                    hi = mid - 1
            cur_target = cur_target[:lo]
            if (
                len(
                    self._build_html_text(cur_title, "", level, {"target": cur_target})
                    + overflow_note
                )
                <= max_length
            ):
                return (
                    self._build_html_text(cur_title, "", level, {"target": cur_target})
                    + overflow_note
                )
            lo, hi = 0, len(cur_title)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                cand = (
                    self._build_html_text(
                        cur_title[:mid], "", level, {"target": cur_target}
                    )
                    + overflow_note
                )
                if len(cand) <= max_length:
                    lo = mid
                else:
                    hi = mid - 1
            cur_title = cur_title[:lo]
        return (
            self._build_html_text(cur_title, "", level, {"target": cur_target})
            + overflow_note
        )

    def _get_opener(self) -> urllib.request.OpenerDirector:
        handlers: list[urllib.request.BaseHandler] = []
        if self.config.proxy:
            proxy_handler = urllib.request.ProxyHandler(
                {"http": self.config.proxy, "https": self.config.proxy}
            )
            handlers.append(proxy_handler)
        return urllib.request.build_opener(*handlers)

    def _http_request(
        self,
        endpoint: str,
        data: bytes | None,
        headers: dict[str, str],
        timeout: float = 15.0,
    ) -> dict[str, Any] | None:
        url = f"https://api.telegram.org/bot{self.config.bot_token}/{endpoint}"
        req = urllib.request.Request(url, data=data, headers=headers)
        opener = self._get_opener()

        for attempt in range(2):
            try:
                with opener.open(req, timeout=timeout) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw)
            except urllib.error.HTTPError as exc:
                try:
                    err_body = json.loads(exc.read().decode("utf-8"))
                except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                    err_body = {}

                # Rate limiting 429
                if exc.code == 429 and attempt == 0:
                    retry_after = (
                        err_body.get("parameters", {}).get("retry_after", 2)
                        if isinstance(err_body, dict)
                        else 2
                    )
                    retry_after = min(max(int(retry_after), 1), 5)
                    logger.warning(
                        "Telegram rate limit hit (429). Retrying after %d s",
                        retry_after,
                    )
                    time.sleep(retry_after)
                    continue

                masked = self._mask_token(self.config.bot_token)
                logger.warning(
                    "Telegram API HTTP %d for bot %s: %s",
                    exc.code,
                    masked,
                    self._sanitize(err_body or exc.reason),
                )
                return None
            except urllib.error.URLError as exc:
                logger.warning(
                    "Telegram connection error to bot endpoint %s: %s",
                    endpoint,
                    self._sanitize(exc.reason),
                )
                return None
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Unexpected error communicating with Telegram: %s",
                    self._sanitize(exc),
                )
                return None
        return None

    def _send_text(self, text: str) -> bool:
        payload: dict[str, Any] = {
            "chat_id": self.config.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_notification": self.config.silent,
        }
        if self.config.thread_id is not None:
            payload["message_thread_id"] = self.config.thread_id

        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        resp = self._http_request("sendMessage", data=data, headers=headers)
        return bool(resp and resp.get("ok"))

    def _encode_multipart(
        self,
        fields: dict[str, Any],
        file_field: str,
        file_name: str,
        file_bytes: bytes,
        mime_type: str,
    ) -> tuple[bytes, str]:
        def _escape_disp(val: Any) -> str:
            return (
                str(val)
                .replace("\r", "")
                .replace("\n", "")
                .replace("\\", "\\\\")
                .replace('"', '\\"')
            )

        boundary = f"----OspfTopoVizBoundary{secrets.token_hex(12)}"
        buffer = io.BytesIO()

        for key, value in fields.items():
            if value is None:
                continue
            encoded_val = (
                ("true" if value else "false")
                if isinstance(value, bool)
                else str(value)
            )
            buffer.write(f"--{boundary}\r\n".encode())
            buffer.write(
                f'Content-Disposition: form-data; name="{_escape_disp(key)}"\r\n\r\n'.encode()
            )
            buffer.write(f"{encoded_val}\r\n".encode())

        buffer.write(f"--{boundary}\r\n".encode())
        buffer.write(
            f'Content-Disposition: form-data; name="{_escape_disp(file_field)}"; '
            f'filename="{_escape_disp(file_name)}"\r\n'.encode()
        )
        buffer.write(f"Content-Type: {mime_type}\r\n\r\n".encode())
        buffer.write(file_bytes)
        buffer.write(f"\r\n--{boundary}--\r\n".encode())

        content_type = f"multipart/form-data; boundary={boundary}"
        return buffer.getvalue(), content_type

    def _send_file(
        self,
        endpoint: str,
        file_field: str,
        file_name: str,
        file_bytes: bytes,
        mime_type: str,
        caption: str | None = None,
    ) -> bool:
        fields: dict[str, Any] = {
            "chat_id": self.config.chat_id,
            "disable_notification": self.config.silent,
        }
        if self.config.thread_id is not None:
            fields["message_thread_id"] = self.config.thread_id
        if caption:
            fields["caption"] = caption
            fields["parse_mode"] = "HTML"

        body, content_type = self._encode_multipart(
            fields, file_field, file_name, file_bytes, mime_type
        )
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
        }
        resp = self._http_request(endpoint, data=body, headers=headers)
        return bool(resp and resp.get("ok"))

    def send_alert(
        self,
        title: str,
        message: str,
        level: str = "warning",
        attachment_path: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """Send formatted alert to Telegram."""
        if not self.config.enabled:
            return False
        if not self.config.bot_token or not self.config.chat_id:
            logger.warning(
                "Telegram notifier is enabled but bot_token or chat_id is missing."
            )
            return False

        # Severity filter
        configured_level = SEVERITY_LEVELS.get(self.config.min_severity.lower(), 1)
        alert_level = SEVERITY_LEVELS.get(level.lower(), 1)
        if alert_level < configured_level:
            return False

        # Cooldown filter
        cooldown_key = self._cooldown_key(level, title, message, metadata)
        if self._is_rate_limited(cooldown_key):
            logger.debug(
                "Alert '%s' suppressed due to cooldown (%d s)",
                title,
                self.config.cooldown_seconds,
            )
            return False

        try:
            formatted_html = self._build_html_text(title, message, level, metadata)

            # Check attachment
            valid_attachment: Path | None = None
            if attachment_path:
                p = Path(attachment_path)
                if p.is_file():
                    valid_attachment = p
                else:
                    logger.warning(
                        "Attachment path '%s' does not exist; falling back to text",
                        self._sanitize(attachment_path),
                    )

            if valid_attachment:
                mime, _ = mimetypes.guess_type(str(valid_attachment))
                mime = mime or "application/octet-stream"
                is_image = mime.startswith(
                    "image/"
                ) and valid_attachment.suffix.lower() in (
                    ".png",
                    ".jpg",
                    ".jpeg",
                )
                if is_image and not self.config.send_image:
                    valid_attachment = None

            sent = False
            if valid_attachment:
                mime, _ = mimetypes.guess_type(str(valid_attachment))
                mime = mime or "application/octet-stream"
                file_bytes = valid_attachment.read_bytes()

                is_image = mime.startswith(
                    "image/"
                ) and valid_attachment.suffix.lower() in (
                    ".png",
                    ".jpg",
                    ".jpeg",
                )

                caption = self._build_bounded_html_text(
                    title, message, level, metadata, max_length=1024
                )
                if is_image:
                    sent = self._send_file(
                        endpoint="sendPhoto",
                        file_field="photo",
                        file_name=valid_attachment.name,
                        file_bytes=file_bytes,
                        mime_type=mime,
                        caption=caption,
                    )
                else:
                    sent = self._send_file(
                        endpoint="sendDocument",
                        file_field="document",
                        file_name=valid_attachment.name,
                        file_bytes=file_bytes,
                        mime_type=mime,
                        caption=caption,
                    )
            elif len(formatted_html) > 4096:
                # Plain text exceeding 4096 chars: upload full HTML as document
                doc_bytes = formatted_html.encode("utf-8")
                truncated_caption = self._build_bounded_html_text(
                    title,
                    message,
                    level,
                    metadata,
                    max_length=1024,
                    overflow_note="\n\n<i>[Alert text exceeded 4096 chars; full log attached]</i>",
                )
                sent = self._send_file(
                    endpoint="sendDocument",
                    file_field="document",
                    file_name="alert_details.html",
                    file_bytes=doc_bytes,
                    mime_type="text/html",
                    caption=truncated_caption,
                )
            else:
                sent = self._send_text(formatted_html)

            if sent:
                self._record_sent(cooldown_key)
            return sent

        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Failed to dispatch Telegram alert safely: %s", self._sanitize(exc)
            )
            return False
