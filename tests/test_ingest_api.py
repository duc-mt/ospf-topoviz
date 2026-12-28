"""Unit tests for POST /api/ingest/lsdb and debounced IngestCoordinator."""

from __future__ import annotations

import json
import time

from src.web.server import WebApp


def _sample_ingest_payload(metric: int = 10, rid: str = "10.0.0.2") -> dict:
    return {
        "source": "bgpls-or-sidecar",
        "mode": "snapshot",
        "lsdb": {
            "router_lsas": [
                {
                    "router_id": "10.0.0.1",
                    "area": "0.0.0.0",
                    "links": [
                        {
                            "kind": "p2p",
                            "link_id": rid,
                            "metric": metric,
                            "link_data": "10.12.0.1",
                        }
                    ],
                },
                {
                    "router_id": rid,
                    "area": "0.0.0.0",
                    "links": [
                        {
                            "kind": "p2p",
                            "link_id": "10.0.0.1",
                            "metric": 10,
                            "link_data": "10.12.0.2",
                        }
                    ],
                },
            ],
            "network_lsas": [],
        },
    }


def test_ingest_requires_bearer_token_when_configured_returns_401(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("OSPF_MONITOR_INGEST_TOKEN", "secret-token-123")
    app = WebApp(tmp_path / "data", tmp_path / "topology.html")
    body = json.dumps(_sample_ingest_payload()).encode("utf-8")

    unauth = app.handle("POST", "/api/ingest/lsdb", body=body, headers={})
    assert unauth.status == 401

    wrong = app.handle(
        "POST",
        "/api/ingest/lsdb",
        body=body,
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert wrong.status == 401

    ok_resp = app.handle(
        "POST",
        "/api/ingest/lsdb",
        body=body,
        headers={
            "Authorization": "Bearer secret-token-123",
            "Content-Type": "application/json",
        },
    )
    assert ok_resp.status in (200, 202)


def test_ingest_valid_lsdb_updates_baseline_events_and_broadcasts_sse(tmp_path) -> None:
    app = WebApp(tmp_path / "data", tmp_path / "topology.html")
    sub = app.broker.subscribe()
    try:
        # 1. Initial baseline ingest
        r1 = app.handle(
            "POST",
            "/api/ingest/lsdb",
            body=json.dumps(_sample_ingest_payload(metric=10)).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert r1.status in (200, 202)
        assert app.current_graph() is not None

        # 2. Metric change ingest produces event + SSE frame
        r2 = app.handle(
            "POST",
            "/api/ingest/lsdb",
            body=json.dumps(_sample_ingest_payload(metric=75)).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        assert r2.status in (200, 202)
        events, total = app.history.query_events(event_type="link_cost_changed")
        assert total == 1
        assert events[0]["details"]["new_metric"] == 75
        assert not sub.empty()
    finally:
        app.broker.unsubscribe(sub)


def test_ingest_burst_is_debounced_into_single_pipeline_run(tmp_path) -> None:
    from src.realtime.ingest import IngestCoordinator

    app = WebApp(tmp_path / "data", tmp_path / "topology.html")
    coord = IngestCoordinator(
        app.data_dir,
        app.engine,
        app.broker,
        debounce_seconds=0.25,
    )
    for m in range(10, 20):
        res = coord.submit(_sample_ingest_payload(metric=m))
        assert res["accepted"] is True
        assert res["queued"] is True
        time.sleep(0.01)

    coord.wait(timeout=3.0)
    assert app.history.count() == 1
    g = app.current_graph()
    assert g is not None
    assert g.edges["10.0.0.1", "10.0.0.2"]["metric"] == 19


def test_ingest_rejects_csrf_simple_content_types(tmp_path) -> None:
    app = WebApp(tmp_path / "data", tmp_path / "topology.html")
    body = json.dumps(_sample_ingest_payload()).encode("utf-8")

    for hdrs in (
        {"Content-Type": "text/plain"},
        {"Content-Type": "application/x-www-form-urlencoded"},
        {"Content-Type": "multipart/form-data; boundary=x"},
        {},
    ):
        resp = app.handle("POST", "/api/ingest/lsdb", body=body, headers=hdrs)
        assert resp.status == 415, f"expected 415 for headers={hdrs}, got {resp.status}"
    assert app.current_graph() is None


def test_ingest_rejects_cross_origin_and_cross_site_headers(tmp_path) -> None:
    app = WebApp(tmp_path / "data", tmp_path / "topology.html")
    body = json.dumps(_sample_ingest_payload()).encode("utf-8")

    for hdrs in (
        {
            "Content-Type": "application/json",
            "Host": "127.0.0.1:8080",
            "Origin": "https://evil.example",
        },
        {
            "Content-Type": "application/json",
            "Host": "127.0.0.1:8080",
            "Origin": "null",
        },
        {
            "Content-Type": "application/json",
            "Origin": "http://127.0.0.1:8080",
        },
        {
            "Content-Type": "application/json",
            "Host": "127.0.0.1:8080",
            "Sec-Fetch-Site": "cross-site",
        },
        {
            "Content-Type": "application/json",
            "Host": "127.0.0.1:8080",
            "Sec-Fetch-Site": "same-site",
        },
    ):
        resp = app.handle("POST", "/api/ingest/lsdb", body=body, headers=hdrs)
        assert resp.status == 403, f"expected 403 for headers={hdrs}, got {resp.status}"
    assert app.current_graph() is None

    same_origin = app.handle(
        "POST",
        "/api/ingest/lsdb",
        body=body,
        headers={
            "Content-Type": "application/json",
            "Host": "127.0.0.1:8080",
            "Origin": "http://127.0.0.1:8080",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    assert same_origin.status == 200
    assert app.current_graph() is not None


def test_ingest_fails_closed_on_empty_client_host_without_token(tmp_path) -> None:
    app = WebApp(tmp_path / "data", tmp_path / "topology.html")
    body = json.dumps(_sample_ingest_payload()).encode("utf-8")

    resp = app.handle(
        "POST",
        "/api/ingest/lsdb",
        body=body,
        headers={"Content-Type": "application/json"},
        client_host="",
    )
    assert resp.status == 401
    assert app.current_graph() is None


def test_passive_exporter_legitimate_http_push_succeeds_on_loopback_and_with_token(
    tmp_path, monkeypatch
) -> None:
    import threading

    from passive.exporter import PassiveExporter
    from src.web.server import create_server

    sample_router = {
        "routerId": "10.0.0.99",
        "areas": {
            "0.0.0.0": {
                "routerLinkStates": [
                    {
                        "lsaType": "router-LSA",
                        "linkStateId": "10.0.0.1",
                        "advertisingRouter": "10.0.0.1",
                        "lsaAge": 120,
                        "links": [
                            {
                                "linkType": "point-to-point",
                                "neighborRouterId": "10.0.0.2",
                                "routerInterfaceAddress": "10.12.0.1",
                                "metric": 10,
                            }
                        ],
                    },
                    {
                        "lsaType": "router-LSA",
                        "linkStateId": "10.0.0.2",
                        "advertisingRouter": "10.0.0.2",
                        "lsaAge": 120,
                        "links": [
                            {
                                "linkType": "point-to-point",
                                "neighborRouterId": "10.0.0.1",
                                "routerInterfaceAddress": "10.12.0.2",
                                "metric": 10,
                            }
                        ],
                    },
                ]
            }
        },
    }
    sample_network = {"areas": {}}

    server = create_server(
        "127.0.0.1",
        0,
        data_dir=tmp_path / "data",
        output_html=tmp_path / "topology.html",
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/api/ingest/lsdb"

        monkeypatch.delenv("OSPF_MONITOR_INGEST_TOKEN", raising=False)
        exp_loopback = PassiveExporter(ingest_url=url, token="")
        assert exp_loopback.push_if_changed(sample_router, sample_network) is True
        assert server.app.current_graph() is not None  # type: ignore[attr-defined]

        monkeypatch.setenv("OSPF_MONITOR_INGEST_TOKEN", "tok-xyz")
        sample_router["areas"]["0.0.0.0"]["routerLinkStates"][0]["links"][0][
            "metric"
        ] = 25
        exp_token = PassiveExporter(ingest_url=url, token="tok-xyz")
        assert exp_token.push_if_changed(sample_router, sample_network) is True
        g = server.app.current_graph()  # type: ignore[attr-defined]
        assert g is not None
        assert g.edges["10.0.0.1", "10.0.0.2"]["metric"] == 25
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_ingest_disabled_in_settings_returns_403(tmp_path) -> None:
    app = WebApp(
        tmp_path / "data",
        tmp_path / "topology.html",
        settings={"realtime": {"ingest": {"enabled": False}}},
    )
    resp = app.handle(
        "POST",
        "/api/ingest/lsdb",
        body=json.dumps(_sample_ingest_payload()).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert resp.status == 403
    assert app.current_graph() is None


def test_ingest_honors_token_env_and_debounce_from_settings(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("CUSTOM_INGEST_TOK", "tok-custom-99")
    app = WebApp(
        tmp_path / "data",
        tmp_path / "topology.html",
        settings={
            "realtime": {
                "ingest": {
                    "enabled": True,
                    "token_env": "CUSTOM_INGEST_TOK",
                    "debounce_seconds": 0.1,
                }
            }
        },
    )
    body = json.dumps(_sample_ingest_payload(metric=10)).encode("utf-8")
    assert (
        app.handle(
            "POST",
            "/api/ingest/lsdb",
            body=body,
            headers={"Content-Type": "application/json"},
        ).status
        == 401
    )
    for m in (10, 20, 30):
        resp = app.handle(
            "POST",
            "/api/ingest/lsdb",
            body=json.dumps(_sample_ingest_payload(metric=m)).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer tok-custom-99",
            },
        )
        assert resp.status == 202
    assert app.ingest.wait(timeout=3.0)
    assert app.history.count() == 1
    g = app.current_graph()
    assert g is not None and g.edges["10.0.0.1", "10.0.0.2"]["metric"] == 30


def test_ingest_dispatches_alerts_exports_events_and_renders_html(tmp_path) -> None:
    from unittest.mock import MagicMock

    dispatcher = MagicMock()
    dispatcher.has_alert_sinks.return_value = True
    output_html = tmp_path / "topology.html"
    app = WebApp(
        tmp_path / "data",
        output_html,
        dispatcher=dispatcher,
    )
    # 1. Baseline ingest creates HTML
    r1 = app.handle(
        "POST",
        "/api/ingest/lsdb",
        body=json.dumps(_sample_ingest_payload(metric=10)).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert r1.status == 200
    assert output_html.exists() and output_html.stat().st_size > 0

    # 2. Metric change triggers export_events + dispatch_alert
    r2 = app.handle(
        "POST",
        "/api/ingest/lsdb",
        body=json.dumps(_sample_ingest_payload(metric=75)).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert r2.status == 200
    assert dispatcher.export_events.called
    exported = dispatcher.export_events.call_args[0][0]
    assert any(ev.event_type == "link_cost_changed" for ev in exported)
    assert dispatcher.dispatch_alert.called
    assert "Changed metrics: 1" in dispatcher.dispatch_alert.call_args.kwargs["message"]

    # 3. Guard-rejected run (node retention drop from 4 -> 2) dispatches critical guard alert
    four_router_payload = {
        "source": "bgpls-or-sidecar",
        "lsdb": {
            "router_lsas": [
                {
                    "router_id": f"10.0.0.{i}",
                    "area": "0.0.0.0",
                    "links": [
                        {
                            "kind": "p2p",
                            "link_id": f"10.0.0.{1 if i == 4 else i + 1}",
                            "metric": 10,
                            "link_data": f"10.0.{i}.1",
                        },
                        {
                            "kind": "p2p",
                            "link_id": f"10.0.0.{4 if i == 1 else i - 1}",
                            "metric": 10,
                            "link_data": f"10.0.{i}.2",
                        },
                    ],
                }
                for i in range(1, 5)
            ],
            "network_lsas": [],
        },
    }
    app.handle(
        "POST",
        "/api/ingest/lsdb",
        body=json.dumps(four_router_payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    dispatcher.dispatch_alert.reset_mock()
    app.handle(
        "POST",
        "/api/ingest/lsdb",
        body=json.dumps(_sample_ingest_payload(metric=10)).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert dispatcher.dispatch_alert.called
    assert dispatcher.dispatch_alert.call_args.kwargs["level"] == "critical"
    assert (
        "guard threshold tripped"
        in dispatcher.dispatch_alert.call_args.kwargs["message"]
    )
