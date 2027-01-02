"""Unit tests for TelegramNotifier."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest

from src.notifier.telegram import TelegramConfig, TelegramNotifier


@pytest.fixture
def base_config() -> TelegramConfig:
    return TelegramConfig(
        enabled=True,
        bot_token="123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
        chat_id="987654321",
        min_severity="warning",
        cooldown_seconds=300,
    )


def test_telegram_config_from_dict_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # Test fallback to env vars
    monkeypatch.setenv("TELEGRAM_ENABLED", "true")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "env_token_123")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "-100123456789")
    monkeypatch.setenv("TELEGRAM_MESSAGE_THREAD_ID", "42")
    monkeypatch.setenv("TELEGRAM_MIN_SEVERITY", "critical")
    monkeypatch.setenv("TELEGRAM_COOLDOWN_SECONDS", "60")
    monkeypatch.setenv("TELEGRAM_SILENT", "true")
    monkeypatch.setenv("TELEGRAM_PROXY_URL", "http://proxy.local:8080")

    cfg = TelegramConfig.from_dict({})
    assert cfg.enabled is True
    assert cfg.bot_token == "env_token_123"
    assert cfg.chat_id == "-100123456789"
    assert cfg.thread_id == 42
    assert cfg.min_severity == "critical"
    assert cfg.cooldown_seconds == 60
    assert cfg.silent is True
    assert cfg.proxy == "http://proxy.local:8080"


def test_telegram_notifier_disabled() -> None:
    notifier = TelegramNotifier(TelegramConfig(enabled=False))
    assert notifier.send_alert("Test", "Message", "critical") is False


def test_telegram_notifier_missing_credentials() -> None:
    notifier = TelegramNotifier(TelegramConfig(enabled=True, bot_token="", chat_id=""))
    assert notifier.send_alert("Test", "Message", "critical") is False


def test_telegram_notifier_severity_filtering(base_config: TelegramConfig) -> None:
    base_config.min_severity = "warning"
    notifier = TelegramNotifier(base_config)
    # "info" should be filtered out
    assert notifier.send_alert("Info Title", "Info body", level="info") is False


def test_telegram_notifier_cooldown(base_config: TelegramConfig) -> None:
    notifier = TelegramNotifier(base_config)
    with patch.object(notifier, "_http_request", return_value={"ok": True}):
        # First send succeeds
        assert (
            notifier.send_alert("Flap Event", "Neighbor down", level="critical") is True
        )
        # Second send within cooldown is suppressed
        assert (
            notifier.send_alert("Flap Event", "Neighbor down", level="critical")
            is False
        )
        # Different title is not suppressed
        assert (
            notifier.send_alert(
                "Different Event", "Other neighbor down", level="critical"
            )
            is True
        )


def test_telegram_notifier_send_text_success(base_config: TelegramConfig) -> None:
    notifier = TelegramNotifier(base_config)
    mock_resp = {"ok": True, "result": {"message_id": 100}}

    with patch.object(notifier, "_http_request", return_value=mock_resp) as mock_req:
        ok = notifier.send_alert(
            title="Link Flap <test>",
            message="OSPF dropped & recovered",
            level="warning",
            metadata={"target": "core-router-1", "footer": "Check tun0"},
        )
        assert ok is True
        mock_req.assert_called_once()
        endpoint = mock_req.call_args.args[0]
        data = mock_req.call_args.kwargs.get("data")
        assert endpoint == "sendMessage"
        assert data is not None
        payload = json.loads(data.decode("utf-8"))
        assert payload["chat_id"] == "987654321"
        assert payload["parse_mode"] == "HTML"
        # Verify HTML escaping
        assert "&lt;test&gt;" in payload["text"]
        assert "&amp;" in payload["text"]
        assert "core-router-1" in payload["text"]


def test_telegram_notifier_long_text_overflow(base_config: TelegramConfig) -> None:
    notifier = TelegramNotifier(base_config)
    mock_resp = {"ok": True, "result": {"message_id": 101}}

    with patch.object(notifier, "_http_request", return_value=mock_resp) as mock_req:
        long_message = "A" * 5000
        ok = notifier.send_alert(
            title="Massive Log",
            message=long_message,
            level="critical",
        )
        assert ok is True
        # Exceeds 4096 chars -> should sendDocument
        endpoint = mock_req.call_args[0][0]
        assert endpoint == "sendDocument"


def test_telegram_notifier_send_photo(
    base_config: TelegramConfig, tmp_path: Path
) -> None:
    notifier = TelegramNotifier(base_config)
    img_file = tmp_path / "topology.png"
    img_file.write_bytes(b"\x89PNG\r\n\x1a\nfakeimagecontent")

    mock_resp = {"ok": True, "result": {"message_id": 102}}
    with patch.object(notifier, "_http_request", return_value=mock_resp) as mock_req:
        ok = notifier.send_alert(
            title="Topology Update",
            message="New network topology generated",
            level="warning",
            attachment_path=str(img_file),
        )
        assert ok is True
        endpoint = mock_req.call_args[0][0]
        assert endpoint == "sendPhoto"


def test_telegram_notifier_attachment_not_found_fallback(
    base_config: TelegramConfig,
) -> None:
    notifier = TelegramNotifier(base_config)
    mock_resp = {"ok": True, "result": {"message_id": 103}}

    with patch.object(notifier, "_http_request", return_value=mock_resp) as mock_req:
        ok = notifier.send_alert(
            title="Missing File",
            message="File doesn't exist",
            level="warning",
            attachment_path="/nonexistent/file/path.png",
        )
        assert ok is True
        # Falls back to sendMessage
        endpoint = mock_req.call_args[0][0]
        assert endpoint == "sendMessage"


def test_telegram_notifier_zero_crash_on_network_error(
    base_config: TelegramConfig,
) -> None:
    notifier = TelegramNotifier(base_config)
    # Simulate network timeout/error
    with patch(
        "urllib.request.OpenerDirector.open",
        side_effect=urllib.error.URLError("Connection refused"),
    ):
        # Must return False and not raise
        assert (
            notifier.send_alert("Network Down", "Test message", level="critical")
            is False
        )


def test_telegram_notifier_rate_limit_429_retry(base_config: TelegramConfig) -> None:
    notifier = TelegramNotifier(base_config)

    # First call returns 429, second succeeds
    err_429 = urllib.error.HTTPError(
        url="https://api.telegram.org",
        code=429,
        msg="Too Many Requests",
        hdrs={},
        fp=io.BytesIO(b'{"ok": false, "parameters": {"retry_after": 1}}'),
    )
    success_resp = io.BytesIO(b'{"ok": true, "result": {}}')

    with (
        patch(
            "urllib.request.OpenerDirector.open", side_effect=[err_429, success_resp]
        ),
        patch("time.sleep") as mock_sleep,
    ):
        ok = notifier.send_alert("Retry Test", "429 test", level="critical")
        assert ok is True
        mock_sleep.assert_called_once_with(1)


def _extract_multipart_field(body: bytes, name: str) -> str:
    text = body.decode("utf-8", errors="replace")
    marker = f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
    start = text.index(marker) + len(marker)
    end = text.index("\r\n--", start)
    return text[start:end]


def _assert_valid_telegram_html(text: str) -> None:
    import re
    from html.parser import HTMLParser

    # No dangling or sliced HTML entities
    assert not re.search(r"&[a-zA-Z0-9#]*$", text), (
        f"dangling entity in: {text[-40:]!r}"
    )
    bad_amp = re.findall(r"&(?!(?:amp|lt|gt|quot|#x27|#\d+);)", text)
    assert not bad_amp, f"bare/invalid ampersand(s) in HTML: {bad_amp!r}"

    stack: list[str] = []

    class Checker(HTMLParser):
        def handle_starttag(
            self, tag: str, attrs: list[tuple[str, str | None]]
        ) -> None:
            stack.append(tag)

        def handle_endtag(self, tag: str) -> None:
            assert stack and stack[-1] == tag, f"mismatched tag </{tag}> with {stack}"
            stack.pop()

    parser = Checker(convert_charrefs=False)
    parser.feed(text)
    parser.close()
    assert stack == [], f"unclosed HTML tag(s): {stack}"


def test_telegram_caption_truncation_preserves_valid_html_and_length_limit(
    base_config: TelegramConfig, tmp_path: Path
) -> None:
    notifier = TelegramNotifier(base_config)
    img_file = tmp_path / "topology.png"
    img_file.write_bytes(b"\x89PNG\r\n\x1a\nfakeimagecontent")
    long_message = '<router & "link"> ' * 90

    with patch.object(notifier, "_http_request", return_value={"ok": True}) as mock_req:
        ok = notifier.send_alert(
            title="Topology Update",
            message=long_message,
            level="warning",
            attachment_path=str(img_file),
            metadata={"target": "core-1", "footer": "Check explorer"},
        )
    assert ok is True
    assert mock_req.call_args.args[0] == "sendPhoto"
    caption = _extract_multipart_field(mock_req.call_args.kwargs["data"], "caption")
    assert len(caption) <= 1024
    assert "... [truncated]" in caption
    _assert_valid_telegram_html(caption)


def test_telegram_long_text_overflow_caption_is_valid_html_under_1024(
    base_config: TelegramConfig,
) -> None:
    notifier = TelegramNotifier(base_config)
    long_message = '<edge & "node"> ' * 350

    with patch.object(notifier, "_http_request", return_value={"ok": True}) as mock_req:
        ok = notifier.send_alert(
            title="Massive Alert",
            message=long_message,
            level="critical",
            metadata={"target": "backbone", "footer": "Full HTML attached"},
        )
    assert ok is True
    assert mock_req.call_args.args[0] == "sendDocument"
    caption = _extract_multipart_field(mock_req.call_args.kwargs["data"], "caption")
    assert len(caption) <= 1024
    _assert_valid_telegram_html(caption)


def test_telegram_cooldown_does_not_suppress_distinct_outages_with_same_title(
    base_config: TelegramConfig,
) -> None:
    notifier = TelegramNotifier(base_config)
    with patch.object(notifier, "_http_request", return_value={"ok": True}) as mock_req:
        assert (
            notifier.send_alert(
                "OSPF Topology Anomaly Detected",
                "Adjacency down with 10.0.0.2",
                level="critical",
            )
            is True
        )
        assert (
            notifier.send_alert(
                "OSPF Topology Anomaly Detected",
                "Adjacency down with 10.0.0.3",
                level="critical",
            )
            is True
        )
        assert (
            notifier.send_alert(
                "OSPF Topology Anomaly Detected",
                "Adjacency down with 10.0.0.2",
                level="critical",
            )
            is False
        )
        assert mock_req.call_count == 2


def test_telegram_cooldown_not_stamped_on_delivery_failure(
    base_config: TelegramConfig,
) -> None:
    notifier = TelegramNotifier(base_config)
    with patch.object(notifier, "_http_request", side_effect=[None, {"ok": True}]):
        assert (
            notifier.send_alert("Flap Event", "Neighbor down", level="critical")
            is False
        )
        assert (
            notifier.send_alert("Flap Event", "Neighbor down", level="critical") is True
        )


def test_telegram_cooldown_persists_across_instances(tmp_path: Path) -> None:
    state_file = tmp_path / ".telegram_cooldown.json"
    cfg = TelegramConfig(
        enabled=True,
        bot_token="123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
        chat_id="987654321",
        min_severity="warning",
        cooldown_seconds=300,
        cooldown_state_path=state_file,
    )
    first = TelegramNotifier(cfg)
    with patch.object(first, "_http_request", return_value={"ok": True}):
        assert (
            first.send_alert("Flap Event", "Neighbor 10.0.0.2 down", level="critical")
            is True
        )

    second = TelegramNotifier(cfg)
    with patch.object(second, "_http_request", return_value={"ok": True}) as mock_req:
        assert (
            second.send_alert("Flap Event", "Neighbor 10.0.0.2 down", level="critical")
            is False
        )
        assert not mock_req.called
        assert (
            second.send_alert("Flap Event", "Neighbor 10.0.0.3 down", level="critical")
            is True
        )
        assert mock_req.call_count == 1


def test_telegram_logs_redact_bot_token_and_proxy_credentials(
    caplog: pytest.LogCaptureFixture,
) -> None:
    cfg = TelegramConfig(
        enabled=True,
        bot_token="987654:SECRET_BOT_TOKEN_XYZ",
        chat_id="123",
        proxy="http://alice:SuperSecretPass@proxy.local:8080",
    )
    notifier = TelegramNotifier(cfg)
    errors = [
        urllib.error.URLError(
            "Failed connecting via http://alice:SuperSecretPass@proxy.local:8080 "
            "to https://api.telegram.org/bot987654:SECRET_BOT_TOKEN_XYZ/sendMessage"
        ),
        RuntimeError(
            "InvalidURL https://api.telegram.org/bot987654:SECRET_BOT_TOKEN_XYZ/sendMessage"
        ),
    ]
    with (
        caplog.at_level("WARNING", logger="ospf_tracker.notifier.telegram"),
        patch("urllib.request.OpenerDirector.open", side_effect=errors),
    ):
        assert notifier.send_alert("Alert A", "Body A", level="critical") is False
        assert notifier.send_alert("Alert B", "Body B", level="critical") is False

    assert "SECRET_BOT_TOKEN_XYZ" not in caplog.text
    assert "SuperSecretPass" not in caplog.text


def test_send_image_false_sends_text_instead_of_uploading_png_as_document(
    tmp_path: Path,
) -> None:
    png = tmp_path / "topo.png"
    png.write_bytes(b"\x89PNG\r\n\x1a\nfake")
    txt = tmp_path / "notes.txt"
    txt.write_text("hello", encoding="utf-8")

    cfg = TelegramConfig(
        enabled=True,
        bot_token="123:ABC",
        chat_id="456",
        send_image=False,
        cooldown_seconds=0,
    )
    notifier = TelegramNotifier(cfg)
    endpoints: list[str] = []

    def _fake_req(endpoint: str, data=None, headers=None, timeout=10):
        endpoints.append(endpoint)
        return {"ok": True}

    with patch.object(notifier, "_http_request", side_effect=_fake_req):
        assert (
            notifier.send_alert(
                "Topo", "msg", level="critical", attachment_path=str(png)
            )
            is True
        )
        assert (
            notifier.send_alert(
                "Notes", "msg", level="critical", attachment_path=str(txt)
            )
            is True
        )
    assert endpoints == ["sendMessage", "sendDocument"]


def test_empty_env_var_does_not_clobber_yaml_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TELEGRAM_PROXY_URL", "")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "")
    monkeypatch.setenv("TELEGRAM_MIN_SEVERITY", "")
    cfg = TelegramConfig.from_dict(
        {
            "enabled": True,
            "bot_token": "123:YAML",
            "chat_id": "999",
            "proxy": "http://proxy:8080",
            "min_severity": "critical",
        }
    )
    assert cfg.bot_token == "123:YAML"
    assert cfg.proxy == "http://proxy:8080"
    assert cfg.min_severity == "critical"


def test_multipart_encodes_lowercase_booleans_and_escapes_filename() -> None:
    notifier = TelegramNotifier(
        TelegramConfig(enabled=True, bot_token="123:ABC", chat_id="123")
    )
    body, _ctype = notifier._encode_multipart(
        {"chat_id": "123", "disable_notification": False, "flag_on": True},
        "photo",
        'topo"bad\r\nX-Inject: 1\\img.png',
        b"PNG",
        "image/png",
    )
    assert b"\r\nfalse\r\n" in body
    assert b"\r\ntrue\r\n" in body
    assert b"\r\nFalse\r\n" not in body
    assert b"\r\nTrue\r\n" not in body
    assert b"\r\nX-Inject:" not in body
    assert b'filename="topo\\"badX-Inject: 1\\\\img.png"' in body
