"""Unit tests for Prometheus /metrics exposition endpoint."""

from __future__ import annotations

import networkx as nx

from src.graph_engine import TopologyDiff
from src.web.server import WebApp


def test_metrics_endpoint_renders_valid_prometheus_text_format(tmp_path) -> None:
    app = WebApp(tmp_path / "data", tmp_path / "topology.html")
    g = nx.DiGraph()
    g.add_node("10.0.0.1", type="router", areas=["0.0.0.0"])
    g.add_node("10.0.0.2", type="router", areas=["0.0.0.0"])
    g.add_node("net-10.0.0.0", type="network", areas=["0.0.0.0"])
    g.add_edge("10.0.0.1", "10.0.0.2", metric=10, area="0.0.0.0")
    app.engine.save_graph(g)

    diff = TopologyDiff(
        baseline_available=True,
        added_nodes=[{"id": "10.0.0.2", "type": "router", "areas": ["0.0.0.0"]}],
        findings=[
            {
                "category": "route",
                "kind": "ROUTE_MISSING",
                "severity": "critical",
                "router": "10.0.0.1",
                "subject": "10.9.0.0/24",
                "message": "missing",
            }
        ],
    )
    app.history.record(g, diff, run_id="run-1", timestamp="2026-11-21T12:00:00+00:00")

    resp = app.handle("GET", "/metrics")
    assert resp.status == 200
    assert resp.content_type.startswith("text/plain; version=0.0.4")
    text = resp.body.decode("utf-8")
    assert "# TYPE ospf_topoviz_nodes gauge" in text
    assert 'ospf_topoviz_nodes{type="router"} 2' in text
    assert 'ospf_topoviz_nodes{type="network"} 1' in text
    assert "ospf_topoviz_links 1" in text
    assert 'ospf_topoviz_findings{severity="critical"} 1' in text
    assert 'ospf_topoviz_events_total{event_name="node",status="up"} 1' in text
    assert "ospf_topoviz_poll_running 0" in text
    assert "ospf_topoviz_last_poll_timestamp_seconds " in text


def test_prometheus_counters_remain_monotonic_across_history_pruning(tmp_path) -> None:
    from src.graph_engine import HistoryStore
    from src.metrics import render_prometheus_metrics

    g = nx.DiGraph()
    g.add_node("10.0.0.1", type="router", areas=["0.0.0.0"])
    g.add_node("10.0.0.2", type="router", areas=["0.0.0.0"])
    g.add_edge("10.0.0.1", "10.0.0.2", metric=10, area="0.0.0.0")

    history = HistoryStore(tmp_path / "history.db", max_runs=2)
    for i in range(1, 6):
        diff = TopologyDiff(
            baseline_available=True,
            added_nodes=[{"id": f"10.0.1.{i}", "type": "router", "areas": ["0.0.0.0"]}],
        )
        history.record(
            g,
            diff,
            run_id=f"20261201T00000{i}Z-0000000{i}",
            timestamp=f"2026-12-01T00:00:0{i}+00:00",
        )

    assert history.count() == 2
    text = render_prometheus_metrics(g, history)
    assert "ospf_topoviz_history_runs_total 5" in text
    assert 'ospf_topoviz_events_total{event_name="node",status="up"} 5' in text
