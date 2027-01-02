"""Unit tests for Grafana Loki, Zabbix Trapper, and JSONL EventLog exporters."""

from __future__ import annotations

import json
import socketserver
import struct
import threading
from unittest.mock import MagicMock, patch

from src.events import TopologyEvent
from src.notifier.event_log import EventLogConfig, EventLogExporter
from src.notifier.loki import LokiConfig, LokiExporter
from src.notifier.zabbix import ZabbixConfig, ZabbixExporter


def _sample_events() -> list[TopologyEvent]:
    return [
        TopologyEvent(
            event_id="run-1:1",
            run_id="run-1",
            timestamp="2026-11-21T12:00:00+00:00",
            event_type="link_down",
            event_name="metric",
            object_status="down",
            severity="warning",
            object_id="10.0.0.2",
            detected_by="10.0.0.1",
            area="0.0.0.0",
            summary="Link down: 10.0.0.1 -> 10.0.0.2",
            details={"old_metric": 10},
        ),
        TopologyEvent(
            event_id="run-1:2",
            run_id="run-1",
            timestamp="2026-11-21T12:00:00+00:00",
            event_type="network_up",
            event_name="network",
            object_status="up",
            severity="info",
            object_id="10.99.0.0/24",
            detected_by="10.0.0.1",
            area="0.0.0.0",
            summary="Prefix advertised: 10.99.0.0/24",
            details={},
        ),
    ]


def test_loki_exporter_posts_valid_streams_json_with_ospfwatcher_labels() -> None:
    cfg = LokiConfig(
        enabled=True,
        url="http://loki.local:3100/loki/api/v1/push",
        job="ospf-topoviz",
        asn="65001",
        watcher_name="lab-watcher",
        tenant_id="tenant-1",
    )
    exporter = LokiExporter(cfg)
    mock_resp = MagicMock()
    mock_resp.status = 204
    mock_resp.__enter__.return_value = mock_resp

    with patch(
        "urllib.request.OpenerDirector.open", return_value=mock_resp
    ) as mock_open:
        ok = exporter.export_events(_sample_events())
        assert ok is True
        req = mock_open.call_args[0][0]
        assert req.get_header("X-scope-orgid") == "tenant-1"
        body = json.loads(req.data.decode("utf-8"))
        assert "streams" in body and len(body["streams"]) == 2
        labels = body["streams"][0]["stream"]
        assert labels["job"] == "ospf-topoviz"
        assert labels["event_name"] == "metric"
        assert labels["event_status"] == "down"
        assert labels["area_num"] == "0.0.0.0"
        assert labels["asn"] == "65001"
        assert labels["watcher_name"] == "lab-watcher"
        ns_ts, msg = body["streams"][0]["values"][0]
        assert ns_ts.isdigit()
        assert json.loads(msg)["event_id"] == "run-1:1"


def test_zabbix_trapper_encodes_zbxd_header_and_parses_response() -> None:
    received: list[dict] = []

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            hdr = self.request.recv(13)
            assert hdr[:5] == b"ZBXD\x01"
            (length,) = struct.unpack("<Q", hdr[5:13])
            data = b""
            while len(data) < length:
                chunk = self.request.recv(length - len(data))
                if not chunk:
                    break
                data += chunk
            received.append(json.loads(data.decode("utf-8")))
            resp = b'{"response":"success","info":"processed: 2; failed: 0; total: 2"}'
            self.request.sendall(b"ZBXD\x01" + struct.pack("<Q", len(resp)) + resp)

    with socketserver.TCPServer(("127.0.0.1", 0), Handler) as srv:
        port = srv.server_address[1]
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        cfg = ZabbixConfig(
            enabled=True, server="127.0.0.1", port=port, host="ospf-core"
        )
        assert ZabbixExporter(cfg).export_events(_sample_events()) is True
        t.join(timeout=2)

    assert len(received) == 1
    assert received[0]["request"] == "sender data"
    keys = [item["key"] for item in received[0]["data"]]
    assert keys == ["ospf_neighbor_up_down", "ospf_network_up_down"]


def test_event_log_exporter_appends_jsonl_without_crashing(tmp_path) -> None:
    log_path = tmp_path / "nested" / "events.jsonl"
    exp = EventLogExporter(EventLogConfig(enabled=True, path=log_path))
    written = exp.export_events(_sample_events())
    assert written == 2
    lines = [
        json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    assert len(lines) == 2
    assert lines[0]["event_type"] == "link_down"
    assert lines[1]["event_type"] == "network_up"


def test_loki_rejects_non_http_and_malformed_urls() -> None:
    bad_urls = (
        "file:///etc/passwd",
        "ftp://loki.local/push",
        "http:///loki",
        "https://",
        "http://loki.local/push\nX-Inject: 1",
    )
    with (
        patch("urllib.request.urlopen", side_effect=AssertionError("must not open")),
        patch(
            "urllib.request.OpenerDirector.open",
            side_effect=AssertionError("must not open"),
        ),
    ):
        for url in bad_urls:
            exp = LokiExporter(LokiConfig(enabled=True, url=url))
            assert exp.export_events(_sample_events()) is False, url


def test_loki_blocks_http_redirects_and_does_not_leak_tenant_header() -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    sink_hits: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path == "/push":
                self.send_response(303)
                self.send_header("Location", "/sink")
                self.end_headers()
                return
            sink_hits.append(dict(self.headers.items()))
            self.send_response(204)
            self.end_headers()

        def do_GET(self) -> None:
            sink_hits.append(dict(self.headers.items()))
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/push"
        exp = LokiExporter(LokiConfig(enabled=True, url=url, tenant_id="tenant-secret"))
        assert exp.export_events(_sample_events()) is False
        assert sink_hits == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_zabbix_trapper_handles_reserved_header_clock_failed_count_and_ipv6_brackets(
    monkeypatch,
) -> None:
    import socket

    def _run_with_response(resp_bytes: bytes, reserved: int = 0):
        received: list[dict] = []

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                hdr = self.request.recv(13)
                assert hdr[:5] == b"ZBXD\x01"
                length, req_res = struct.unpack("<II", hdr[5:13])
                assert req_res == 0
                data = b""
                while len(data) < length:
                    chunk = self.request.recv(length - len(data))
                    if not chunk:
                        break
                    data += chunk
                received.append(json.loads(data.decode("utf-8")))
                self.request.sendall(
                    b"ZBXD\x01"
                    + struct.pack("<II", len(resp_bytes), reserved)
                    + resp_bytes
                )

        with socketserver.TCPServer(("127.0.0.1", 0), Handler) as srv:
            port = srv.server_address[1]
            t = threading.Thread(target=srv.handle_request, daemon=True)
            t.start()
            cfg = ZabbixConfig(
                enabled=True, server="127.0.0.1", port=port, host="ospf-core"
            )
            ok = ZabbixExporter(cfg).export_events(_sample_events())
            t.join(timeout=2)
        return ok, received

    ok, received = _run_with_response(
        b'{"response":"success","info":"processed: 2; failed: 0; total: 2"}', reserved=1
    )
    assert ok is True
    assert all(isinstance(item.get("clock"), int) for item in received[0]["data"])

    ok_fail, _ = _run_with_response(
        b'{"response":"success","info":"processed: 0; failed: 2; total: 2"}'
    )
    assert ok_fail is False

    seen_hosts: list[str] = []
    real_conn = socket.create_connection

    def _spy_conn(addr, timeout=None):
        seen_hosts.append(addr[0])
        raise OSError("refused")

    monkeypatch.setattr(socket, "create_connection", _spy_conn)
    cfg6 = ZabbixConfig(enabled=True, server="[::1]", port=10051, max_retries=0)
    assert ZabbixExporter(cfg6).export_events(_sample_events()) is False
    assert seen_hosts == ["::1"]
    monkeypatch.setattr(socket, "create_connection", real_conn)


def test_loki_ns_timestamp_exact_int64_and_naive_utc(monkeypatch) -> None:
    import time
    from datetime import UTC, datetime

    iso_aware = "2026-10-27T12:34:56.123456+00:00"
    dt = datetime(2026, 10, 27, 12, 34, 56, 123456, tzinfo=UTC)
    delta = dt - datetime(1970, 1, 1, tzinfo=UTC)
    want_ns = str(
        (delta.days * 86_400 + delta.seconds) * 1_000_000_000
        + delta.microseconds * 1_000
    )
    assert LokiExporter._ns_timestamp(iso_aware) == want_ns

    monkeypatch.setenv("TZ", "Asia/Ho_Chi_Minh")
    if hasattr(time, "tzset"):
        time.tzset()
    try:
        assert LokiExporter._ns_timestamp(
            "2026-10-27T12:34:56"
        ) == LokiExporter._ns_timestamp("2026-10-27T12:34:56+00:00")
    finally:
        monkeypatch.undo()
        if hasattr(time, "tzset"):
            time.tzset()


def test_event_log_rotates_and_serializes_concurrent_writes(tmp_path) -> None:
    log_path = tmp_path / "events.jsonl"
    exp = EventLogExporter(
        EventLogConfig(enabled=True, path=log_path, max_bytes=300, backup_count=2)
    )
    events = _sample_events()
    for _ in range(10):
        assert exp.export_events([events[0]]) == 1

    assert (tmp_path / "events.jsonl.1").exists()
    assert (tmp_path / "events.jsonl.2").exists()
    assert not (tmp_path / "events.jsonl.3").exists()
    assert log_path.stat().st_size <= 600

    conc_path = tmp_path / "concurrent.jsonl"
    conc_exp = EventLogExporter(
        EventLogConfig(
            enabled=True, path=conc_path, max_bytes=1024 * 1024, backup_count=2
        )
    )
    threads = [
        threading.Thread(
            target=lambda: [conc_exp.export_events([events[0]]) for _ in range(20)]
        )
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    raw_lines = conc_path.read_text(encoding="utf-8").splitlines()
    assert len(raw_lines) == 160
    assert all(json.loads(line)["event_type"] == "link_down" for line in raw_lines)


def test_loki_retries_transient_errors_and_skips_client_4xx() -> None:
    import io
    import urllib.error

    cfg = LokiConfig(
        enabled=True,
        url="http://loki.local:3100/loki/api/v1/push",
        max_retries=2,
        retry_backoff=0.0,
    )
    exp = LokiExporter(cfg)
    err_503 = urllib.error.HTTPError(
        cfg.url, 503, "Service Unavailable", {}, io.BytesIO(b"busy")
    )
    ok_resp = MagicMock()
    ok_resp.status = 204
    ok_resp.__enter__.return_value = ok_resp

    with patch(
        "urllib.request.OpenerDirector.open", side_effect=[err_503, ok_resp]
    ) as m_open:
        assert exp.export_events(_sample_events()) is True
        assert m_open.call_count == 2

    err_400 = urllib.error.HTTPError(
        cfg.url, 400, "Bad Request", {}, io.BytesIO(b"bad")
    )
    with patch("urllib.request.OpenerDirector.open", side_effect=[err_400]) as m_open2:
        assert exp.export_events(_sample_events()) is False
        assert m_open2.call_count == 1


def test_zabbix_retries_transient_errors_and_enforces_overall_recv_deadline(
    monkeypatch,
) -> None:
    import socket
    import time

    calls = 0
    real_conn = socket.create_connection

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            hdr = self.request.recv(13)
            length, _reserved = struct.unpack("<II", hdr[5:13])
            data = b""
            while len(data) < length:
                chunk = self.request.recv(length - len(data))
                if not chunk:
                    break
                data += chunk
            resp = b'{"response":"success","info":"processed: 2; failed: 0; total: 2"}'
            self.request.sendall(b"ZBXD\x01" + struct.pack("<II", len(resp), 0) + resp)

    with socketserver.TCPServer(("127.0.0.1", 0), Handler) as srv:
        port = srv.server_address[1]
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()

        def _flaky_conn(addr, timeout=None):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError("temporary reset")
            return real_conn(addr, timeout=timeout)

        monkeypatch.setattr(socket, "create_connection", _flaky_conn)
        cfg = ZabbixConfig(
            enabled=True,
            server="127.0.0.1",
            port=port,
            host="ospf-core",
            max_retries=1,
            retry_backoff=0.0,
        )
        assert ZabbixExporter(cfg).export_events(_sample_events()) is True
        assert calls == 2
        t.join(timeout=2)
    monkeypatch.setattr(socket, "create_connection", real_conn)

    stop_trickle = threading.Event()

    class TrickleHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            hdr = self.request.recv(13)
            length, _reserved = struct.unpack("<II", hdr[5:13])
            remaining = length
            while remaining > 0:
                chunk = self.request.recv(remaining)
                if not chunk:
                    break
                remaining -= len(chunk)
            try:
                self.request.sendall(b"ZBXD\x01" + struct.pack("<II", 100, 0))
                for _ in range(100):
                    if stop_trickle.is_set():
                        break
                    self.request.sendall(b"x")
                    time.sleep(0.05)
            except OSError:
                pass

    with socketserver.TCPServer(("127.0.0.1", 0), TrickleHandler) as srv:
        port = srv.server_address[1]
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            start = time.monotonic()
            cfg_slow = ZabbixConfig(
                enabled=True,
                server="127.0.0.1",
                port=port,
                timeout=0.15,
                max_retries=0,
            )
            assert ZabbixExporter(cfg_slow).export_events(_sample_events()) is False
            assert time.monotonic() - start < 0.7
        finally:
            stop_trickle.set()
            t.join(timeout=2)


def test_loki_exporter_supports_bearer_basic_auth_custom_headers_and_redacts_secrets(
    monkeypatch, caplog
) -> None:
    import base64
    import logging

    for env_key in (
        "OSPF_MONITOR_LOKI_TOKEN",
        "OSPF_MONITOR_LOKI_USERNAME",
        "OSPF_MONITOR_LOKI_PASSWORD",
    ):
        monkeypatch.delenv(env_key, raising=False)

    mock_resp = MagicMock()
    mock_resp.status = 204
    mock_resp.__enter__.return_value = mock_resp

    # Bearer token via env
    monkeypatch.setenv("OSPF_MONITOR_LOKI_TOKEN", "tok-secret")
    cfg_bearer = LokiConfig.from_dict(
        {"enabled": True, "url": "http://loki.local/loki/api/v1/push"}
    )
    with patch(
        "urllib.request.OpenerDirector.open", return_value=mock_resp
    ) as mock_open:
        assert LokiExporter(cfg_bearer).export_events(_sample_events()) is True
        req = mock_open.call_args[0][0]
        assert req.get_header("Authorization") == "Bearer tok-secret"

    # Basic auth via env (no bearer token)
    monkeypatch.delenv("OSPF_MONITOR_LOKI_TOKEN", raising=False)
    monkeypatch.setenv("OSPF_MONITOR_LOKI_USERNAME", "lokiuser")
    monkeypatch.setenv("OSPF_MONITOR_LOKI_PASSWORD", "lokipass")
    cfg_basic = LokiConfig.from_dict(
        {"enabled": True, "url": "http://loki.local/loki/api/v1/push"}
    )
    expected_basic = base64.b64encode(b"lokiuser:lokipass").decode("ascii")
    with patch(
        "urllib.request.OpenerDirector.open", return_value=mock_resp
    ) as mock_open:
        assert LokiExporter(cfg_basic).export_events(_sample_events()) is True
        req = mock_open.call_args[0][0]
        assert req.get_header("Authorization") == f"Basic {expected_basic}"

    # Explicit headers override auto-generated Authorization and forward custom headers
    cfg_custom = LokiConfig.from_dict(
        {
            "enabled": True,
            "url": "http://loki.local/loki/api/v1/push",
            "headers": {"X-Custom": "1", "Authorization": "Bearer custom"},
        }
    )
    with patch(
        "urllib.request.OpenerDirector.open", return_value=mock_resp
    ) as mock_open:
        assert LokiExporter(cfg_custom).export_events(_sample_events()) is True
        req = mock_open.call_args[0][0]
        assert req.get_header("Authorization") == "Bearer custom"
        assert req.get_header("X-custom") == "1"

    # Warning log redacts bearer_token and password
    cfg_redact = LokiConfig(
        enabled=True,
        url="http://loki.local/loki/api/v1/push",
        bearer_token="tok-secret",
        password="lokipass",
        max_retries=0,
    )
    with (
        caplog.at_level(logging.WARNING, logger="ospf_tracker.notifier.loki"),
        patch(
            "urllib.request.OpenerDirector.open",
            side_effect=OSError("failed with tok-secret and lokipass"),
        ),
    ):
        assert LokiExporter(cfg_redact).export_events(_sample_events()) is False
    assert "tok-secret" not in caplog.text
    assert "lokipass" not in caplog.text
    assert "[REDACTED]" in caplog.text
