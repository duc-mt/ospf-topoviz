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
    cfg6 = ZabbixConfig(enabled=True, server="[::1]", port=10051)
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
