"""Unit tests for WebhookNotifier and NotifierDispatcher."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from src.events import TopologyEvent
from src.notifier.dispatcher import NotifierDispatcher
from src.notifier.telegram import TelegramConfig, TelegramNotifier
from src.notifier.webhook import WebhookConfig, WebhookNotifier


def _ev(etype: str = "link_down", severity: str = "warning") -> TopologyEvent:
    return TopologyEvent(
        event_id="run-1:1",
        run_id="run-1",
        timestamp="2026-11-21T12:00:00+00:00",
        event_type=etype,
        event_name="metric",
        object_status="down",
        severity=severity,
        object_id="10.0.0.2",
        detected_by="10.0.0.1",
        area="0.0.0.0",
        summary="Link down: 10.0.0.1 -> 10.0.0.2",
        details={},
    )


def test_webhook_slack_payload_format_and_severity_filter() -> None:
    cfg = WebhookConfig(
        name="slack-noc",
        enabled=True,
        url="https://hooks.example.test/services/123",
        format="slack",
        min_severity="warning",
    )
    notifier = WebhookNotifier(cfg)
    payload = notifier.format_payload(
        "OSPF Changed", "1 link down", "critical", {"target": "OSPF"}
    )
    assert "blocks" in payload
    assert "*OSPF Changed*" in payload["blocks"][0]["text"]["text"]

    # Info below min_severity="warning" should be filtered out without HTTP request
    with patch("urllib.request.OpenerDirector.open") as mock_open:
        assert notifier.send_alert("Heartbeat", "In Sync", level="info") is False
        assert not mock_open.called

        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__.return_value = mock_resp
        mock_open.return_value = mock_resp
        assert notifier.send_alert("Alert", "Link down", level="warning") is True
        assert mock_open.called
        req = mock_open.call_args[0][0]
        sent = json.loads(req.data.decode("utf-8"))
        assert "blocks" in sent


def test_webhook_teams_discord_generic_formats() -> None:
    for fmt, key in (
        ("teams", "attachments"),
        ("teams_legacy", "@type"),
        ("discord", "content"),
        ("generic", "title"),
    ):
        n = WebhookNotifier(
            WebhookConfig(enabled=True, url="https://x.test", format=fmt)
        )
        p = n.format_payload("Title", "Body", "warning")
        assert key in p


def test_webhook_event_type_filter_skips_unsubscribed_events() -> None:
    n = WebhookNotifier(
        WebhookConfig(
            enabled=True,
            url="https://hooks.example.test/1",
            events=["link_down"],
        )
    )
    assert n.matches_events([_ev("link_down")]) is True
    assert n.matches_events([_ev("node_added")]) is False


def test_dispatcher_routes_to_telegram_and_multiple_webhooks_without_raising() -> None:
    tg = MagicMock(spec=TelegramNotifier)
    tg.config = TelegramConfig(
        enabled=True, bot_token="t", chat_id="1", min_severity="info"
    )
    tg.send_alert.return_value = True

    wh_fail = WebhookNotifier(
        WebhookConfig(name="bad", enabled=True, url="https://bad.invalid")
    )
    wh_ok = WebhookNotifier(
        WebhookConfig(name="good", enabled=True, url="https://good.test")
    )

    with (
        patch.object(wh_fail, "send_alert", side_effect=RuntimeError("boom")),
        patch.object(wh_ok, "send_alert", return_value=True) as mock_ok,
    ):
        disp = NotifierDispatcher(telegram=tg, webhooks=[wh_fail, wh_ok])
        disp.dispatch_alert(
            title="OSPF Topology Changed",
            message="Link down",
            level="warning",
            events=[_ev("link_down")],
        )
        assert tg.send_alert.called
        assert mock_ok.called


def test_event_filtered_webhook_receives_critical_guard_trip_alert_but_skips_info_heartbeat() -> (
    None
):
    from src.graph_engine import TopologyDiff
    from src.notifier.dispatcher import dispatch_topology_alerts

    wh = WebhookNotifier(
        WebhookConfig(
            name="noc",
            enabled=True,
            url="https://hooks.example.test/1",
            min_severity="warning",
            events=["link_down"],
        )
    )
    assert wh.matches_events((), level="critical") is True
    assert wh.matches_events((), level="info") is False

    disp = NotifierDispatcher(telegram=None, webhooks=[wh])
    graph = {"nodes": [{"id": "10.0.0.1"}], "edges": []}
    guard_diff = TopologyDiff(
        baseline_updated=False, suspect_reasons=["lost 50% of nodes"]
    )
    in_sync_diff = TopologyDiff(baseline_updated=True, suspect_reasons=[])

    with patch.object(wh, "send_alert", return_value=True) as mock_send:
        dispatch_topology_alerts(disp, guard_diff, graph, events=())
        assert mock_send.call_count == 1
        assert mock_send.call_args.kwargs["level"] == "critical"

        dispatch_topology_alerts(disp, in_sync_diff, graph, events=())
        assert mock_send.call_count == 1


def test_alerting_master_toggle_false_disables_all_sinks(monkeypatch) -> None:
    monkeypatch.delenv("TELEGRAM_ENABLED", raising=False)
    for disabled_val in (False, "false"):
        settings = {
            "alerting": {
                "enabled": disabled_val,
                "telegram": {"enabled": True, "bot_token": "t", "chat_id": "1"},
                "webhooks": [{"enabled": True, "url": "https://x.test"}],
                "loki": {"enabled": True, "url": "http://loki:3100/loki/api/v1/push"},
                "zabbix": {"enabled": True, "server": "127.0.0.1"},
                "event_log": {"enabled": True, "path": "/tmp/e.jsonl"},
            }
        }
        disp = NotifierDispatcher.from_settings(settings)
        assert disp.has_alert_sinks() is False
        assert disp.telegram is not None and disp.telegram.config.enabled is False
        assert disp.webhooks == []
        assert disp.loki is None
        assert disp.zabbix is None
        assert disp.event_log is None


def test_webhook_rejects_non_http_and_malformed_urls() -> None:
    bad_urls = (
        "file:///etc/passwd",
        "ftp://example.test/hook",
        "http:///nohost",
        "https://",
        "http://example.test/ok\r\nX-Evil: 1",
    )
    with (
        patch("urllib.request.urlopen", side_effect=AssertionError("must not open")),
        patch(
            "urllib.request.OpenerDirector.open",
            side_effect=AssertionError("must not open"),
        ),
    ):
        for url in bad_urls:
            n = WebhookNotifier(WebhookConfig(enabled=True, url=url))
            assert n.send_alert("T", "M", level="critical") is False, url


def test_webhook_blocks_http_redirects_and_does_not_leak_auth_header() -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    sink_hits: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/secret-sink")
                self.end_headers()
                return
            sink_hits.append(dict(self.headers.items()))
            self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            sink_hits.append(dict(self.headers.items()))
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/start"
        n = WebhookNotifier(
            WebhookConfig(
                enabled=True,
                url=url,
                headers={"Authorization": "Bearer topsecret"},
            )
        )
        assert n.send_alert("T", "M", level="critical") is False
        assert sink_hits == []
        assert not any("Authorization" in h for h in sink_hits)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_discord_webhook_sets_custom_user_agent_and_truncates_to_2000_chars() -> None:
    import json
    from unittest.mock import MagicMock, patch

    notifier = WebhookNotifier(
        WebhookConfig(
            name="disc",
            enabled=True,
            url="https://discord.example/api/webhooks/1/2",
            format="discord",
        )
    )
    mock_resp = MagicMock()
    mock_resp.status = 204
    mock_resp.__enter__.return_value = mock_resp
    with patch("urllib.request.OpenerDirector.open", return_value=mock_resp) as m_open:
        assert notifier.send_alert("T", "x" * 2500, level="critical") is True
    req = m_open.call_args[0][0]
    ua = req.get_header("User-agent")
    assert ua and ua.startswith("ospf-topoviz/")
    body = json.loads(req.data.decode("utf-8"))
    assert len(body["content"]) <= 2000

    custom = WebhookNotifier(
        WebhookConfig(
            name="disc-custom",
            enabled=True,
            url="https://discord.example/api/webhooks/1/2",
            format="discord",
            headers={"User-Agent": "custom/1"},
        )
    )
    with patch("urllib.request.OpenerDirector.open", return_value=mock_resp) as m_open2:
        assert custom.send_alert("T", "ok", level="critical") is True
    assert m_open2.call_args[0][0].get_header("User-agent") == "custom/1"


def test_slack_webhook_escapes_mrkdwn_and_truncates_section_to_3000_chars() -> None:
    notifier = WebhookNotifier(
        WebhookConfig(
            name="sl", enabled=True, url="https://hooks.slack.example/1", format="slack"
        )
    )
    payload = notifier.format_payload(
        "Alert <1>", "<script>&> " + ("a&b " * 900), "critical"
    )
    sec_text = payload["blocks"][0]["text"]["text"]
    assert "<script>" not in sec_text
    assert "&lt;script&gt;&amp;&gt;" in sec_text
    assert "&lt;1&gt;" in sec_text
    assert len(sec_text) <= 3000
    # Ensure no dangling truncated HTML entity at the end
    assert (
        not sec_text.endswith("&")
        and not sec_text.endswith("&l")
        and not sec_text.endswith("&a")
    )


def test_webhook_retries_transient_5xx_and_429_but_not_400() -> None:
    import io
    import urllib.error

    cfg = WebhookConfig(
        name="wh-retry",
        enabled=True,
        url="https://hooks.example.test/retry",
        max_retries=2,
        retry_backoff=0.0,
    )
    notifier = WebhookNotifier(cfg)
    ok_resp = MagicMock()
    ok_resp.status = 200
    ok_resp.__enter__.return_value = ok_resp

    err_503 = urllib.error.HTTPError(
        cfg.url, 503, "Service Unavailable", {}, io.BytesIO(b"busy")
    )
    with patch(
        "urllib.request.OpenerDirector.open", side_effect=[err_503, ok_resp]
    ) as m_open:
        assert notifier.send_alert("T", "M", level="critical") is True
        assert m_open.call_count == 2

    err_429 = urllib.error.HTTPError(
        cfg.url, 429, "Too Many Requests", {}, io.BytesIO(b"slow")
    )
    with patch(
        "urllib.request.OpenerDirector.open", side_effect=[err_429, ok_resp]
    ) as m_open2:
        assert notifier.send_alert("T", "M", level="critical") is True
        assert m_open2.call_count == 2

    err_400 = urllib.error.HTTPError(
        cfg.url, 400, "Bad Request", {}, io.BytesIO(b"bad")
    )
    with patch("urllib.request.OpenerDirector.open", side_effect=[err_400]) as m_open3:
        assert notifier.send_alert("T", "M", level="critical") is False
        assert m_open3.call_count == 1


def test_webhook_env_url_does_not_bleed_across_multiple_entries(monkeypatch) -> None:
    monkeypatch.setenv("OSPF_MONITOR_WEBHOOK_URL", "https://slack.example/secret")
    monkeypatch.setenv("CUSTOM_DISCORD_HOOK", "https://discord.example/hook")

    disp_multi = NotifierDispatcher.from_settings(
        {
            "alerting": {
                "webhooks": [
                    {
                        "name": "slack",
                        "enabled": True,
                        "url": "https://slack.example/explicit",
                    },
                    {"name": "blank", "enabled": True, "url": ""},
                ]
            }
        }
    )
    assert disp_multi.webhooks[0].config.url == "https://slack.example/explicit"
    assert disp_multi.webhooks[1].config.url == ""

    disp_url_env = NotifierDispatcher.from_settings(
        {
            "alerting": {
                "webhooks": [
                    {
                        "name": "slack",
                        "enabled": True,
                        "url": "https://slack.example/explicit",
                    },
                    {
                        "name": "discord",
                        "enabled": True,
                        "url": "",
                        "url_env": "CUSTOM_DISCORD_HOOK",
                    },
                ]
            }
        }
    )
    assert disp_url_env.webhooks[1].config.url == "https://discord.example/hook"

    disp_single = NotifierDispatcher.from_settings(
        {"alerting": {"webhooks": [{"name": "only", "enabled": True, "url": ""}]}}
    )
    assert disp_single.webhooks[0].config.url == "https://slack.example/secret"


def test_webhook_teams_adaptive_card_and_legacy_message_card() -> None:
    teams = WebhookNotifier(
        WebhookConfig(enabled=True, url="https://teams.example/hook", format="teams")
    )
    card_crit = teams.format_payload("Core Down", "x" * 5000, "critical")
    assert card_crit["type"] == "message"
    att = card_crit["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    content = att["content"]
    assert content["type"] == "AdaptiveCard"
    assert content["version"] == "1.4"
    assert content["body"][0]["color"] == "Attention"
    assert len(content["body"][1]["text"]) <= 4000

    assert (
        teams.format_payload("Warn", "Body", "warning")["attachments"][0]["content"][
            "body"
        ][0]["color"]
        == "Warning"
    )
    assert (
        teams.format_payload("Info", "Body", "info")["attachments"][0]["content"][
            "body"
        ][0]["color"]
        == "Good"
    )

    legacy = WebhookNotifier(
        WebhookConfig(
            enabled=True, url="https://teams.example/legacy", format="teams_legacy"
        )
    )
    msg = legacy.format_payload("Title", "Body", "warning")
    assert msg["@type"] == "MessageCard"
    assert msg["themeColor"] == "E67E22"


def test_dispatcher_fans_out_alerts_and_exports_concurrently() -> None:
    import threading

    from src.notifier.loki import LokiConfig, LokiExporter
    from src.notifier.zabbix import ZabbixConfig, ZabbixExporter

    alert_barrier = threading.Barrier(2, timeout=2.0)
    wh1 = WebhookNotifier(
        WebhookConfig(name="w1", enabled=True, url="https://w1.example")
    )
    wh2 = WebhookNotifier(
        WebhookConfig(name="w2", enabled=True, url="https://w2.example")
    )
    alert_entered: list[str] = []
    alert_lock = threading.Lock()

    def _wait_alert(name: str):
        def _inner(**_kw):
            alert_barrier.wait()
            with alert_lock:
                alert_entered.append(name)
            return True

        return _inner

    with (
        patch.object(wh1, "send_alert", side_effect=_wait_alert("w1")),
        patch.object(wh2, "send_alert", side_effect=_wait_alert("w2")),
    ):
        NotifierDispatcher(webhooks=[wh1, wh2]).dispatch_alert(
            "Title", "Body", level="warning", events=[_ev()]
        )
    assert set(alert_entered) == {"w1", "w2"}

    export_barrier = threading.Barrier(2, timeout=2.0)
    loki = LokiExporter(LokiConfig(enabled=True, url="http://loki.local/push"))
    zabbix = ZabbixExporter(ZabbixConfig(enabled=True, server="127.0.0.1"))
    export_entered: list[str] = []
    export_lock = threading.Lock()

    def _wait_export(name: str):
        def _inner(_evs):
            export_barrier.wait()
            with export_lock:
                export_entered.append(name)
            return True

        return _inner

    with (
        patch.object(loki, "export_events", side_effect=_wait_export("loki")),
        patch.object(zabbix, "export_events", side_effect=_wait_export("zabbix")),
    ):
        NotifierDispatcher(loki=loki, zabbix=zabbix).export_events([_ev()])
    assert set(export_entered) == {"loki", "zabbix"}
