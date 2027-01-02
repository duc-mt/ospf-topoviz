"""
==============================================================================
Module Name:   test_web_server.py
Description:   --serve: the embedded HTTP server, its REST endpoints, error handling and the poll lock.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-27
Version:       1.0.0
License:       MIT
==============================================================================
"""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from copy import deepcopy
from pathlib import Path

import pytest

import main
from src import TrackerError
from src.config import ConfigError, ServerOptions
from src.graph_engine import GraphEngine, HistoryStore, TopologyDiff
from src.parser import OSPFParser
from src.poller import PollBusyError, PollLock
from src.web.server import (
    PollCoordinator,
    PollScheduler,
    WebApp,
    create_server,
    run_server,
)
from tests.test_graph_engine import topology

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "vyos"
R1, R3 = "10.0.0.1", "10.0.0.3"


def sample_topology() -> dict:
    text = {
        n: (SAMPLE / n).read_text(encoding="utf-8")
        for n in ("router_lsdb.txt", "network_lsdb.txt", "external_lsdb.txt")
    }
    return OSPFParser("vyos").parse(
        text["router_lsdb.txt"], text["network_lsdb.txt"], text["external_lsdb.txt"]
    )


class Site:
    """A WebApp over a temp data directory, with helpers to call it and to feed its history."""

    def __init__(
        self,
        tmp_path: Path,
        poll_fn=None,
        *,
        poll_cooldown: float | None = None,
    ) -> None:
        self.data = tmp_path / "data"
        self.page = tmp_path / "output" / "topology.html"
        self.engine = GraphEngine(self.data)
        self.app = WebApp(
            self.data, self.page, poll_fn=poll_fn, poll_cooldown=poll_cooldown
        )

    def call(self, method: str, target: str):
        response = self.app.handle(method, target)
        if response.content_type.startswith("application/json"):
            return response.status, json.loads(response.body)
        return response.status, response.body.decode()

    def get(self, target: str):
        return self.call("GET", target)

    def run(self, parsed: dict | None = None, **kw) -> str:
        self.engine.process(parsed or topology(), **kw)
        return self.engine.last_run_id


@pytest.fixture
def site(tmp_path):
    return Site(tmp_path)


def ok(result):
    status, body = result
    assert status == 200, body
    assert body["status"] == "ok"
    return body["data"]


def error(result, status: int):
    got, body = result
    assert (
        got == status and body["status"] == "error" and isinstance(body["error"], str)
    ), (got, body)
    return body["error"]


# ----------------------------------------------------------------- creation
def test_the_server_can_be_created_and_closed_without_any_arguments_but_host_and_port():
    server = create_server(
        "127.0.0.1", 0
    )  # port 0: let the OS pick one, so the test never collides
    try:
        assert server.server_address[0] == "127.0.0.1" and server.server_port > 0
        assert isinstance(server.app, WebApp)
    finally:
        server.server_close()


def test_the_server_binds_an_ipv6_address_when_given_one():
    if not socket.has_ipv6:
        pytest.skip("no IPv6 on this host")
    try:
        server = create_server("::1", 0)
    except OSError:
        pytest.skip("cannot bind ::1 here")
    try:
        assert server.address_family == socket.AF_INET6
    finally:
        server.server_close()


def test_a_port_that_is_taken_is_an_os_error():
    first = create_server("127.0.0.1", 0)
    try:
        with pytest.raises(OSError):
            create_server("127.0.0.1", first.server_port)
    finally:
        first.server_close()


# -------------------------------------------------------------------- page
def test_the_root_serves_the_latest_explorer_page(site):
    status, text = site.get("/")  # the page is plain text on an error, not JSON
    assert status == 404 and "no topology has been drawn yet" in text
    site.page.parent.mkdir(parents=True)
    site.page.write_text("<!DOCTYPE html><title>t</title>", encoding="utf-8")
    response = site.app.handle("GET", "/")
    assert response.status == 200 and response.content_type.startswith("text/html")
    assert response.body == b"<!DOCTYPE html><title>t</title>"
    site.page.write_text("<!DOCTYPE html><title>newer</title>", encoding="utf-8")
    assert (
        b"newer" in site.app.handle("GET", "/").body
    )  # always the latest, never cached in memory


def test_a_query_string_does_not_change_the_page(site):
    site.page.parent.mkdir(parents=True)
    site.page.write_text("<html>x</html>", encoding="utf-8")
    assert (
        site.app.handle("GET", "/?run=1&x=../../etc/passwd").body == b"<html>x</html>"
    )


def test_root_renders_from_history_when_html_file_is_missing(site):
    site.run()
    assert not site.page.exists()
    response = site.app.handle("GET", "/")
    assert response.status == 200 and response.content_type.startswith("text/html")
    body = response.body.decode("utf-8")
    assert "<!DOCTYPE html>" in body and R1 in body


def test_root_renders_fresh_html_when_history_is_newer_than_static_page(site):
    import os

    site.page.parent.mkdir(parents=True, exist_ok=True)
    site.page.write_text("<html>stale-static-marker</html>", encoding="utf-8")
    old = time.time() - 60
    os.utime(site.page, (old, old))
    site.run()
    response = site.app.handle("GET", "/")
    assert response.status == 200 and response.content_type.startswith("text/html")
    body = response.body.decode("utf-8")
    assert (
        "stale-static-marker" not in body and "<!DOCTYPE html>" in body and R1 in body
    )


def test_root_serves_static_page_when_html_is_newer_than_history(site):
    import os

    site.run()
    site.page.parent.mkdir(parents=True, exist_ok=True)
    site.page.write_text("<html>custom-newer</html>", encoding="utf-8")
    future = time.time() + 60
    os.utime(site.page, (future, future))
    response = site.app.handle("GET", "/")
    assert response.status == 200 and response.body == b"<html>custom-newer</html>"


# ------------------------------------------------------------------- status
def test_status_before_any_run_is_a_healthy_empty_answer(site):
    data = ok(site.get("/api/status"))
    assert data["has_topology"] is False and data["baseline_timestamp"] is None
    assert (data["node_count"], data["link_count"], data["history_runs"]) == (0, 0, 0)
    assert data["recent_findings"] == [] and data["latest_run_id"] is None
    assert data["poll"] == {"configured": False, "running": False, "last": None}


def test_status_reports_the_baseline_counts_and_the_latest_run(site):
    first = site.run()
    second = site.run(topology(extra_routers=1))
    data = ok(site.get("/api/status"))
    assert data["has_topology"] and (data["node_count"], data["link_count"]) == (6, 12)
    assert data["history_runs"] == 2 and data["latest_run_id"] == second != first
    assert (
        data["baseline_timestamp"]
        == json.loads(site.engine.current_path.read_text())["metadata"]["generated_at"]
    )


def test_status_lists_the_recent_findings_of_the_latest_run_trimmed_to_the_useful_fields(
    site,
):
    graph, _ = site.engine.process(topology())
    findings = [
        {
            "severity": "critical",
            "kind": "ROUTE_MISSING",
            "router": R1,
            "subject": "10.9.0.0/24",
            "message": "m",
            "hint": "h",
            "data": {"big": "x" * 50},
        }
    ] * 25
    HistoryStore(site.data / "history" / "history.db").record(
        graph, TopologyDiff(findings=findings)
    )
    shown = ok(site.get("/api/status"))["recent_findings"]
    assert len(shown) == 20
    assert set(shown[0]) == {"severity", "kind", "router", "subject", "message"}


# ------------------------------------------------------------------ history
def test_the_history_lists_runs_newest_first(site):
    ids = [site.run(topology(extra_routers=n)) for n in range(3)]
    data = ok(site.get("/api/history"))
    assert [r["run_id"] for r in data["runs"]] == ids[::-1] and data["total"] == 3
    assert "graph_json" not in data["runs"][0]
    assert [r["run_id"] for r in ok(site.get("/api/history?limit=2"))["runs"]] == ids[
        :0:-1
    ]


def test_the_history_of_a_server_with_no_runs_is_an_empty_list(site):
    assert ok(site.get("/api/history")) == {"runs": [], "total": 0}


@pytest.mark.parametrize(
    "query",
    [
        "limit=0",
        "limit=501",
        "limit=abc",
        "limit=-1",
        "limit=1.5",
        "limit=",
        "limit=1&limit=2",
        "limit=1e3",
    ],
)
def test_a_bad_history_limit_is_a_400(site, query):
    site.run()
    error(site.get(f"/api/history?{query}"), 400)


def test_one_run_comes_back_with_its_graph(site):
    run_id = site.run()
    data = ok(site.get(f"/api/history/{run_id}"))
    assert data["run_id"] == run_id and data["node_count"] == 5
    assert {n["id"] for n in data["graph"]["nodes"]} == {
        f"10.0.0.{i}" for i in range(1, 6)
    }
    assert data["graph"]["schema_version"] and "graph_json" not in data


def test_an_unknown_run_is_a_404_and_a_malformed_id_is_a_400(site):
    site.run()
    error(site.get("/api/history/20990101T000000Z-deadbeef"), 404)
    for bad in ("a%20b", "..%2f..%2fetc", "x;drop", "é", "a" * 65, "%27or%271"):
        error(site.get(f"/api/history/{bad}"), 400)


def test_a_past_run_can_be_drawn_as_a_scene_against_the_run_before_it(site):
    first = site.run()
    second = site.run(topology(extra_routers=1))
    scene_1 = ok(site.get(f"/api/history/{first}/scene"))
    scene_2 = ok(site.get(f"/api/history/{second}/scene"))
    assert len(scene_1["nodes"]) == 5 and len(scene_2["nodes"]) == 6
    assert (
        scene_2["meta"]["history"]["run_id"] == second
        and scene_1["meta"]["history"]["run_id"] == first
    )
    added = [n["id"] for n in scene_2["nodes"] if n.get("status") == "added"]
    assert added == ["10.0.0.6"]  # drawn as what that run changed
    assert not any(
        n.get("status") == "added" for n in scene_1["nodes"]
    )  # the first run has nothing to compare


def test_scenes_are_cached_and_identical_on_a_second_request(site):
    run_id = site.run()
    assert site.app.scene_for_run(run_id) is site.app.scene_for_run(run_id)


def test_a_scene_of_an_unknown_run_is_a_404(site):
    site.run()
    error(site.get("/api/history/20990101T000000Z-deadbeef/scene"), 404)


# -------------------------------------------------------------------- trace
@pytest.fixture
def traced(site):
    site.run(sample_topology())
    return site


def test_a_trace_to_an_address_follows_the_shortest_path(traced):
    data = ok(traced.get(f"/api/trace?source={R1}&dest=192.168.1.3"))
    assert data["source"] == R1 and data["prefix"] == "192.168.1.0/24"
    assert data["hops"] and data["hops"][0]["id"] == R1
    assert data["paths"][0] == data["hops"]
    assert {"id", "label", "type"} <= set(data["hops"][0])


def test_a_trace_to_a_prefix_works_and_so_does_one_to_an_external_route(traced):
    assert (
        ok(traced.get(f"/api/trace?source={R1}&dest=10.0.0.3/32"))["hops"][-1]["id"]
        == R3
    )
    external = ok(traced.get(f"/api/trace?source={R1}&dest=172.16.50.9"))
    assert external["prefix"] == "172.16.50.0/24" and external["spf_cost"] == 21
    assert (
        external["externals"][0]["asbr"] == R3
        and external["externals"][0]["selected"] is True
    )
    assert external["hops"][-1]["id"] == R3


def test_an_address_nothing_covers_is_a_clean_no_route_answer(traced):
    data = ok(traced.get(f"/api/trace?source={R1}&dest=2001:db8::1"))
    assert (
        data["prefix"] is None and data["paths"] == [] and data["verdict"] == "no route"
    )


@pytest.mark.parametrize(
    "query",
    [
        "",
        f"source={R1}",
        "dest=10.0.0.3",
        f"source={R1}&source={R3}&dest=10.0.0.3",
        "source=abc&dest=10.0.0.3",
        f"source={R1}/24&dest=10.0.0.3",
        f"source={R1};rm -rf /&dest=10.0.0.3",
        f"source={R1}&dest=10.0.0.0/33",
        f"source={R1}&dest=not-an-ip",
        f"source={R1}&dest=10.0.0.1/abc",
        f"source={R1}&dest=" + "1" * 70,
        f"source={R1}&dest=%27%20OR%201=1",
        "source=&dest=10.0.0.3",
        "source=%00&dest=10.0.0.3",
    ],
)
def test_a_trace_with_bad_input_is_a_400_never_a_crash(traced, query):
    error(traced.get(f"/api/trace?{query}"), 400)


def test_a_trace_from_a_router_that_is_not_in_the_topology_is_a_404(traced):
    assert "10.7.7.7" in error(
        traced.get("/api/trace?source=10.7.7.7&dest=10.0.0.3"), 404
    )
    network = next(
        n
        for n in traced.engine.load_graph(traced.engine.current_path).nodes
        if n.startswith("net-")
    )
    error(
        traced.get(f"/api/trace?source={network}&dest=10.0.0.3"), 400
    )  # a transit network is not a router ID


def test_a_trace_before_any_run_is_a_404(site):
    assert "no topology" in error(
        site.get(f"/api/trace?source={R1}&dest=10.0.0.3"), 404
    )


# --------------------------------------------------------------------- poll
def test_polling_without_a_poller_is_not_implemented(site):
    error(site.call("POST", "/api/poll"), 501)


def test_a_poll_runs_in_the_background_and_a_second_one_is_refused_meanwhile(tmp_path):
    release, started = threading.Event(), threading.Event()

    def slow_poll() -> int:
        started.set()
        release.wait(5)
        return 0

    site = Site(tmp_path, poll_fn=slow_poll, poll_cooldown=0)
    status, body = site.call("POST", "/api/poll")
    assert status == 202 and body["data"]["started"] is True
    assert started.wait(5)
    assert site.app.coordinator.snapshot()["running"] is True
    error(site.call("POST", "/api/poll"), 409)
    assert ok(site.get("/api/status"))["poll"]["running"] is True
    release.set()
    site.app.coordinator.wait(5)
    last = ok(site.get("/api/status"))["poll"]
    assert (
        last["running"] is False
        and last["last"]["exit_code"] == 0
        and last["last"]["error"] is None
    )
    assert last["last"]["trigger"] == "api" and last["last"]["finished"]
    assert (
        site.call("POST", "/api/poll")[0] == 202
    )  # and a new one can start afterwards
    site.app.coordinator.wait(5)


def test_a_poll_that_fails_is_reported_and_the_server_carries_on(tmp_path):
    outcomes = iter(
        [TrackerError("device 192.0.2.1 timed out"), RuntimeError("boom"), 7]
    )

    def poll() -> int:
        result = next(outcomes)
        if isinstance(result, BaseException):
            raise result
        return result

    site = Site(tmp_path, poll_fn=poll, poll_cooldown=0)
    seen = []
    for _ in range(3):
        assert site.call("POST", "/api/poll")[0] == 202
        site.app.coordinator.wait(5)
        seen.append(ok(site.get("/api/status"))["poll"]["last"])
    assert (
        seen[0]["error"] == "device 192.0.2.1 timed out"
        and seen[0]["exit_code"] is None
    )
    assert seen[1]["error"] == "RuntimeError: boom"
    assert seen[2]["error"] is None and seen[2]["exit_code"] == 7


def test_a_poll_lock_held_by_the_cli_or_cron_makes_the_api_answer_409(tmp_path):
    site = Site(tmp_path, poll_fn=lambda: 0)
    with PollLock(site.data / ".poll.lock"):
        assert ok(site.get("/api/status"))["poll"]["running"] is True
        error(site.call("POST", "/api/poll"), 409)
    assert site.call("POST", "/api/poll")[0] == 202
    site.app.coordinator.wait(5)


def test_the_coordinator_without_a_poll_function_refuses_to_trigger(tmp_path):
    coordinator = PollCoordinator(None, tmp_path / ".poll.lock")
    assert coordinator.configured is False
    with pytest.raises(RuntimeError):
        coordinator.trigger()


def test_a_poll_that_loses_the_race_for_the_lock_is_recorded_as_skipped(tmp_path):
    def poll() -> int:
        raise PollBusyError("Another poll is already running; this run was skipped")

    coordinator = PollCoordinator(poll, tmp_path / ".poll.lock")
    assert coordinator.trigger("test") is True
    coordinator.wait(5)
    assert "already running" in coordinator.snapshot()["last"]["error"]


# ------------------------------------------------------------- HTTP details
@pytest.fixture
def live(tmp_path):
    """A real server on a free port, serving in a thread."""
    site = Site(tmp_path, poll_fn=lambda: 0)
    server = create_server(
        "127.0.0.1", 0, data_dir=site.data, output_html=site.page, poll_fn=lambda: 0
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    site.server = server
    site.request = lambda method, path, **kw: _request(
        server.server_port, method, path, **kw
    )
    yield site
    server.shutdown()
    server.server_close()
    thread.join(5)


def _request(port: int, method: str, path: str, body: bytes | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body)
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


def test_real_requests_get_json_with_safe_headers(live):
    status, headers, body = live.request("GET", "/api/status")
    assert (
        status == 200 and headers["Content-Type"] == "application/json; charset=utf-8"
    )
    assert (
        headers["X-Content-Type-Options"] == "nosniff"
        and headers["Cache-Control"] == "no-store"
    )
    assert (
        int(headers["Content-Length"]) == len(body)
        and json.loads(body)["status"] == "ok"
    )
    assert "Python" not in headers.get(
        "Server", ""
    )  # no interpreter version in the banner


def test_the_page_is_served_over_http_and_head_has_no_body(live):
    live.page.parent.mkdir(parents=True)
    live.page.write_text("<html>topology</html>", encoding="utf-8")
    status, headers, body = live.request("GET", "/")
    assert (status, body) == (200, b"<html>topology</html>") and headers[
        "Cache-Control"
    ] == "no-cache"
    status, headers, body = live.request("HEAD", "/")
    assert (
        status == 200
        and body == b""
        and int(headers["Content-Length"]) == len("<html>topology</html>")
    )


def test_unknown_paths_and_traversal_attempts_never_reach_a_file(live):
    secret = live.page.parent.parent / "secret.txt"
    secret.write_text("TOP SECRET", encoding="utf-8")
    for path in (
        "/nope",
        "/api",
        "/api/",
        "/api/nope",
        "/../secret.txt",
        "/%2e%2e/secret.txt",
        "/api/../secret.txt",
        "/secret.txt",
        "//secret.txt",
        "/api/history/../../secret.txt",
        "/output/topology.html",
    ):
        status, _headers, body = live.request("GET", path)
        assert status in (400, 404) and b"TOP SECRET" not in body, path


def test_wrong_methods_are_a_405_with_an_allow_header(live):
    status, headers, body = live.request("GET", "/api/poll")
    assert (
        status == 405
        and headers["Allow"] == "POST"
        and json.loads(body)["status"] == "error"
    )
    status, headers, _ = live.request("POST", "/api/status")
    assert status == 405 and headers["Allow"] == "GET"
    for verb in ("PUT", "DELETE", "PATCH"):
        status, headers, body = live.request(verb, "/api/history")
        assert (
            status == 405
            and "GET" in headers["Allow"]
            and json.loads(body)["status"] == "error"
        )


def test_a_post_with_a_body_still_works_and_many_clients_can_be_served_at_once(live):
    status, _headers, _body = live.request("POST", "/api/poll", body=b"x" * 5000)
    assert status == 202
    live.server.app.coordinator.wait(5)
    results = []

    def hit():
        results.append(live.request("GET", "/api/status")[0])

    threads = [threading.Thread(target=hit) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert results == [200] * 20


# ----------------------------------------------------------------- scheduler
def test_the_scheduler_polls_at_its_interval_until_stopped(tmp_path):
    calls = []
    server = create_server(
        "127.0.0.1",
        0,
        data_dir=tmp_path / "data",
        output_html=tmp_path / "p.html",
        poll_fn=lambda: calls.append(time.monotonic()) or 0,
        poll_interval=0.05,
    )
    assert isinstance(server.app.scheduler, PollScheduler)
    thread = threading.Thread(target=run_server, args=(server,), daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    while len(calls) < 3 and time.monotonic() < deadline:
        time.sleep(0.02)
    server.shutdown()
    thread.join(5)
    assert len(calls) >= 3 and not thread.is_alive()
    settled = len(calls)
    time.sleep(0.2)
    assert len(calls) == settled  # stopped with the server


def test_without_an_interval_or_a_poll_function_there_is_no_schedule(tmp_path):
    for kwargs in ({"poll_interval": 30}, {"poll_fn": lambda: 0}):
        server = create_server(
            "127.0.0.1", 0, data_dir=tmp_path, output_html=tmp_path / "p.html", **kwargs
        )
        try:
            assert server.app.scheduler is None
        finally:
            server.server_close()


# ----------------------------------------------------------- settings & CLI
def test_server_options_take_the_flag_then_the_environment_then_the_file(monkeypatch):
    for key in ("OSPF_MONITOR_HOST", "OSPF_MONITOR_PORT", "OSPF_MONITOR_POLL_INTERVAL"):
        monkeypatch.delenv(key, raising=False)
    assert ServerOptions.from_settings({}) == ServerOptions("127.0.0.1", 8080, 0)
    settings = {"server": {"host": "0.0.0.0", "port": 9000, "poll_interval": 300}}
    assert ServerOptions.from_settings(settings) == ServerOptions("0.0.0.0", 9000, 300)
    monkeypatch.setenv("OSPF_MONITOR_PORT", "9100")
    monkeypatch.setenv("OSPF_MONITOR_POLL_INTERVAL", "60")
    assert ServerOptions.from_settings(settings) == ServerOptions("0.0.0.0", 9100, 60)
    assert (
        ServerOptions.from_settings(settings, port=9200).port == 9200
    )  # --port beats the environment


@pytest.mark.parametrize(
    "settings",
    [
        {"server": "x"},
        {"server": {"port": 70000}},
        {"server": {"port": -1}},
        {"server": {"port": "abc"}},
        {"server": {"poll_interval": -5}},
        {"server": {"host": "bad host;rm"}},
        {"server": {"host": "a/b"}},
    ],
)
def test_bad_server_settings_are_config_errors(settings, monkeypatch):
    for key in ("OSPF_MONITOR_HOST", "OSPF_MONITOR_PORT", "OSPF_MONITOR_POLL_INTERVAL"):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(ConfigError):
        ServerOptions.from_settings(settings)


def test_serve_cannot_be_combined_with_dry_run_or_trace(env, caplog):
    assert env.run("--serve", "--dry-run") == main.EXIT_ERROR
    assert "cannot be combined" in caplog.text
    caplog.clear()
    assert env.run("--serve", "--trace", "10.0.0.3") == main.EXIT_ERROR
    assert env.network.connected == []


def test_serve_starts_the_server_with_the_cli_options_and_a_poll_runs_the_whole_pipeline(
    env, monkeypatch, capsys
):
    monkeypatch.setattr(main, "OUTPUT_HTML", env.tmp / "page.html")
    monkeypatch.delenv("OSPF_MONITOR_PORT", raising=False)
    captured = {}

    def fake_run_server(
        server,
    ):  # stand in for serve_forever: poll once through the real coordinator
        captured["server"] = server
        assert server.app.coordinator.trigger("test") is True
        server.app.coordinator.wait(30)
        captured["status"] = server.app.handle("GET", "/api/status")
        server.server_close()

    monkeypatch.setattr("src.web.server.run_server", fake_run_server)
    assert env.run("--serve", "--port", "0") == main.EXIT_OK
    out = capsys.readouterr().out
    assert "Serving the OSPF topology explorer on http://127.0.0.1:" in out
    last = captured["server"].app.coordinator.snapshot()["last"]
    assert last["exit_code"] == main.EXIT_OK and last["error"] is None
    assert (env.data / "current_state.json").exists() and (
        env.tmp / "page.html"
    ).exists()
    status = json.loads(captured["status"].body)["data"]
    assert status["has_topology"] and status["history_runs"] == 1
    assert status["node_count"] == 4  # the merged two-area fixture: R1..R4


# ------------------------------------------------------------------ the lock
def test_a_cli_run_is_refused_while_another_poll_holds_the_lock(env, caplog, capsys):
    with PollLock(env.data / ".poll.lock"):
        assert env.run() == main.EXIT_ERROR
    assert "Another poll is already running" in caplog.text
    assert (
        env.network.connected == [] and not (env.data / "current_state.json").exists()
    )
    assert "Aborted" not in capsys.readouterr().out
    assert env.run() == main.EXIT_OK  # and it is free again afterwards
    assert not PollLock.is_held(env.data / ".poll.lock")


def test_a_dry_run_does_not_need_the_lock(env):
    with PollLock(env.data / ".poll.lock"):
        assert env.run("--dry-run") == main.EXIT_OK


def test_the_lock_is_released_even_when_the_run_fails(env):
    env.network.devices.clear()  # every seed unreachable
    assert env.run() != main.EXIT_OK
    assert not PollLock.is_held(env.data / ".poll.lock")


def test_a_poll_blocked_by_the_lock_does_not_send_a_failure_alert(env, monkeypatch):
    sent = []
    monkeypatch.setattr(
        "main.TelegramNotifier.send_message",
        lambda self, *a, **k: sent.append(a) or True,
        raising=False,
    )
    with PollLock(env.data / ".poll.lock"):
        env.run()
    assert sent == []


def test_every_page_write_is_atomic_so_the_server_never_serves_half_a_page(
    tmp_path, monkeypatch
):
    from src.explorer import write_explorer
    from tests.explorer_fixture import realistic

    target = tmp_path / "topology.html"
    write_explorer(target, realistic(), TopologyDiff())
    good = target.read_text(encoding="utf-8")
    monkeypatch.setattr(
        "os.replace", lambda *a: (_ for _ in ()).throw(OSError("disk full"))
    )
    with pytest.raises(OSError):
        write_explorer(target, deepcopy(realistic()), TopologyDiff())
    assert target.read_text(encoding="utf-8") == good and [
        p.name for p in tmp_path.iterdir()
    ] == ["topology.html"]


# ------------------------------------------------------- events & SSE stream
def test_api_events_filtering_and_pagination(tmp_path):
    import networkx as nx

    from src.web.server import WebApp

    app = WebApp(tmp_path / "data", tmp_path / "topology.html")
    g = nx.DiGraph()
    g.add_node("10.0.0.1", type="router", areas=["0.0.0.0"])
    g.add_node("10.0.0.2", type="router", areas=["0.0.0.0"])
    diff = TopologyDiff(
        baseline_available=True,
        added_edges=[
            {
                "source": "10.0.0.1",
                "target": "10.0.0.2",
                "metric": 10,
                "area": "0.0.0.0",
            }
        ],
        changed_metrics=[
            {
                "source": "10.0.0.1",
                "target": "10.0.0.2",
                "old_metric": 10,
                "new_metric": 50,
                "area": "0.0.0.0",
            }
        ],
    )
    app.history.record(g, diff, run_id="run-100", timestamp="2026-11-21T10:15:00+00:00")

    resp = app.handle("GET", "/api/events?type=link_cost_changed&limit=10")
    assert resp.status == 200
    data = json.loads(resp.body)["data"]
    assert data["total"] == 1
    assert data["events"][0]["event_type"] == "link_cost_changed"

    bad = app.handle("GET", "/api/events?limit=9999")
    assert bad.status == 400


def test_api_events_histogram_buckets(tmp_path):
    import networkx as nx

    from src.web.server import WebApp

    app = WebApp(tmp_path / "data", tmp_path / "topology.html")
    g = nx.DiGraph()
    g.add_node("10.0.0.1", type="router", areas=["0.0.0.0"])
    diff = TopologyDiff(
        baseline_available=True,
        removed_nodes=[{"id": "10.0.0.9", "type": "router", "areas": ["0.0.0.0"]}],
    )
    app.history.record(g, diff, run_id="run-101", timestamp="2026-11-21T10:20:00+00:00")

    resp = app.handle("GET", "/api/events/histogram?bucket=15m")
    assert resp.status == 200
    data = json.loads(resp.body)["data"]
    assert data["bucket"] == "15m"
    assert len(data["series"]) == 1
    assert data["series"][0]["down"] == 1

    bad = app.handle("GET", "/api/events/histogram?bucket=invalid")
    assert bad.status == 400


def test_api_events_stream_delivers_sse_on_publish(tmp_path):
    import threading
    import time
    import urllib.request

    from src.web.server import create_server

    server = create_server(
        "127.0.0.1", 0, data_dir=tmp_path / "data", output_html=tmp_path / "page.html"
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
    )
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/api/events/stream?max_events=1"

        def pub():
            time.sleep(0.15)
            server.app.broker.publish("topology_updated", {"run_id": "run-200"})

        threading.Thread(target=pub, daemon=True).start()
        with urllib.request.urlopen(url, timeout=3) as resp:
            assert resp.headers.get_content_type() == "text/event-stream"
            raw = resp.read().decode("utf-8")
        assert "event: topology_updated" in raw
        assert '"run_id": "run-200"' in raw or '"run_id":"run-200"' in raw
    finally:
        server.shutdown()
        server.server_close()


def test_poll_rejects_cross_origin_and_cross_site_csrf_requests(tmp_path):
    calls = []
    site = Site(tmp_path, poll_fn=lambda: calls.append(1) or 0)
    bad_headers = (
        {"Host": "127.0.0.1:8080", "Origin": "https://evil.example"},
        {"Host": "127.0.0.1:8080", "Origin": "null"},
        {"Origin": "http://127.0.0.1:8080"},
        {"Host": "127.0.0.1:8080", "Sec-Fetch-Site": "cross-site"},
        {"Host": "127.0.0.1:8080", "Sec-Fetch-Site": "same-site"},
        {"Host": "127.0.0.1:8080", "Referer": "https://evil.example/page"},
    )
    for hdrs in bad_headers:
        resp = site.app.handle("POST", "/api/poll", headers=hdrs)
        assert resp.status == 403, f"expected 403 for {hdrs}, got {resp.status}"
    assert calls == []

    same_origin = site.app.handle(
        "POST",
        "/api/poll",
        headers={
            "Host": "127.0.0.1:8080",
            "Origin": "http://127.0.0.1:8080",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    assert same_origin.status == 202
    site.app.coordinator.wait(5)
    assert len(calls) == 1


def test_poll_enforces_cooldown_after_completion_and_returns_429_with_retry_after(
    tmp_path,
):
    calls = []
    site = Site(tmp_path, poll_fn=lambda: calls.append(1) or 0)
    assert site.app.handle("POST", "/api/poll").status == 202
    site.app.coordinator.wait(5)

    throttled = site.app.handle("POST", "/api/poll")
    assert throttled.status == 429
    retry_after = throttled.headers.get("Retry-After", "")
    assert retry_after.isdigit() and int(retry_after) >= 1
    assert len(calls) == 1

    short_site = Site(
        tmp_path / "short", poll_fn=lambda: calls.append(2) or 0, poll_cooldown=0.1
    )
    assert short_site.app.handle("POST", "/api/poll").status == 202
    short_site.app.coordinator.wait(5)
    assert short_site.app.handle("POST", "/api/poll").status == 429
    time.sleep(0.15)
    assert short_site.app.handle("POST", "/api/poll").status == 202
    short_site.app.coordinator.wait(5)


def test_server_options_parses_and_validates_poll_cooldown(monkeypatch):
    for key in (
        "OSPF_MONITOR_HOST",
        "OSPF_MONITOR_PORT",
        "OSPF_MONITOR_POLL_INTERVAL",
        "OSPF_MONITOR_POLL_COOLDOWN",
    ):
        monkeypatch.delenv(key, raising=False)
    assert (
        ServerOptions.from_settings({"server": {"poll_cooldown": 30}}).poll_cooldown
        == 30.0
    )
    monkeypatch.setenv("OSPF_MONITOR_POLL_COOLDOWN", "5.5")
    assert (
        ServerOptions.from_settings({"server": {"poll_cooldown": 30}}).poll_cooldown
        == 5.5
    )
    monkeypatch.delenv("OSPF_MONITOR_POLL_COOLDOWN", raising=False)
    with pytest.raises(ConfigError):
        ServerOptions.from_settings({"server": {"poll_cooldown": -1}})


def test_events_since_until_accepts_z_and_timezone_offsets(tmp_path):
    import networkx as nx

    site = Site(tmp_path)
    g = nx.DiGraph()
    g.add_node("10.0.0.1", type="router", areas=["0.0.0.0"])
    site.app.history.record(
        g,
        TopologyDiff(
            baseline_available=True,
            added_nodes=[{"id": "10.0.0.2", "type": "router", "areas": ["0.0.0.0"]}],
        ),
        run_id="20261121T120000Z-00000001",
        timestamp="2026-11-21T12:00:00+00:00",
    )
    site.app.history.record(
        g,
        TopologyDiff(
            baseline_available=True,
            added_nodes=[{"id": "10.0.0.3", "type": "router", "areas": ["0.0.0.0"]}],
        ),
        run_id="20261121T130000Z-00000002",
        timestamp="2026-11-21T13:00:00+00:00",
    )
    qs = "since=2026-11-21T12:00:00Z&until=2026-11-21T14:30:00%2B02:00"
    resp = site.app.handle("GET", f"/api/events?{qs}")
    assert resp.status == 200
    data = json.loads(resp.body)["data"]
    assert data["total"] == 1
    assert data["events"][0]["object_id"] == "10.0.0.2"

    hresp = site.app.handle("GET", f"/api/events/histogram?bucket=1h&{qs}")
    assert hresp.status == 200
    series = json.loads(hresp.body)["data"]["series"]
    assert len(series) == 1
    assert series[0]["ts"] == "2026-11-21T12:00:00+00:00"
    assert series[0]["total"] == 1


def test_failed_poll_does_not_broadcast_topology_updated_sse(tmp_path):
    import networkx as nx

    from src import TrackerError
    from src.graph_engine import HistoryStore

    data_dir = tmp_path / "data"
    g = nx.DiGraph()
    g.add_node("10.0.0.1", type="router", areas=["0.0.0.0"])
    store = HistoryStore(data_dir / "history" / "history.db")
    store.record(
        g,
        TopologyDiff(),
        run_id="20261121T100000Z-00000001",
        timestamp="2026-11-21T10:00:00+00:00",
    )

    should_fail = {"flag": True}

    def poll_fn() -> int:
        if should_fail["flag"]:
            raise TrackerError("ssh failed")
        store.record(
            g,
            TopologyDiff(),
            run_id="20261121T110000Z-00000002",
            timestamp="2026-11-21T11:00:00+00:00",
        )
        return 0

    site = Site(tmp_path, poll_fn=poll_fn, poll_cooldown=0.0)
    q = site.app.broker.subscribe()
    try:
        assert site.app.handle("POST", "/api/poll").status == 202
        site.app.coordinator.wait(5)
        assert q.empty()

        # Succeed once -> broadcasts run-2; then record out-of-band run-3 and fail next poll -> no broadcast
        should_fail["flag"] = False
        assert site.app.handle("POST", "/api/poll").status == 202
        site.app.coordinator.wait(5)
        msg = q.get(timeout=1.0)
        assert "topology_updated" in msg and "20261121T110000Z-00000002" in msg

        store.record(
            g,
            TopologyDiff(),
            run_id="20261121T120000Z-00000003",
            timestamp="2026-11-21T12:00:00+00:00",
        )
        should_fail["flag"] = True
        assert site.app.handle("POST", "/api/poll").status == 202
        site.app.coordinator.wait(5)
        assert q.empty()
    finally:
        site.app.broker.unsubscribe(q)


def test_event_broker_close_all_delivers_none_even_when_queue_is_full():
    from src.web.server import EventBroker

    broker = EventBroker(max_queue=2)
    q = broker.subscribe()
    broker.publish("topology_updated", {"run_id": "r1"})
    broker.publish("topology_updated", {"run_id": "r2"})
    assert q.full()
    broker.close_all()
    items = []
    while not q.empty():
        items.append(q.get_nowait())
    assert None in items


def test_non_ascii_digits_in_limit_return_400_and_non_get_events_stream_returns_405(
    tmp_path,
):
    site = Site(tmp_path)
    assert site.app.handle("GET", "/api/history?limit=%C2%B2").status == 400
    assert site.app.handle("GET", "/api/events?limit=%C2%B2").status == 400

    for verb in ("POST", "HEAD"):
        resp = site.app.handle(verb, "/api/events/stream")
        assert resp.status == 405
        assert resp.headers.get("Allow") == "GET"


def test_json_response_rejects_nan_and_infinity():
    from http import HTTPStatus

    from src.web.server import json_response

    with pytest.raises(ValueError):
        json_response(HTTPStatus.OK, {"x": float("nan")})
    with pytest.raises(ValueError):
        json_response(HTTPStatus.OK, {"x": float("inf")})


def test_security_headers_csp_and_frame_options_on_html_api_error_and_sse(live):
    live.page.parent.mkdir(parents=True)
    live.page.write_text("<html>topology</html>", encoding="utf-8")

    status, headers, _body = live.request("GET", "/")
    assert status == 200
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    html_csp = headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in html_csp
    assert "script-src 'unsafe-inline'" in html_csp
    assert "connect-src 'self'" in html_csp
    assert "object-src 'none'" in html_csp

    for method, path, want_status in (
        ("GET", "/api/status", 200),
        ("GET", "/nope", 404),
        ("POST", "/api/status", 405),
    ):
        st, hdrs, _b = live.request(method, path)
        assert st == want_status
        assert hdrs["X-Frame-Options"] == "DENY"
        csp = hdrs["Content-Security-Policy"]
        assert "default-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp

    pub = threading.Timer(
        0.05,
        lambda: live.server.app.broker.publish("topology_updated", {"run_id": "r1"}),
    )
    pub.start()
    try:
        st, hdrs, _b = live.request("GET", "/api/events/stream?max_events=1")
    finally:
        pub.cancel()
    assert st == 200
    assert hdrs["X-Frame-Options"] == "DENY"
    assert hdrs["Referrer-Policy"] == "no-referrer"
    assert "default-src 'none'" in hdrs["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in hdrs["Content-Security-Policy"]


def test_server_500_errors_do_not_leak_filesystem_paths(tmp_path, monkeypatch):
    from pathlib import Path

    from src.graph_engine import GraphEngineError

    site = Site(tmp_path)
    secret_db = tmp_path / "secret" / "history.db"
    monkeypatch.setattr(
        site.app,
        "current_graph",
        lambda: (_ for _ in ()).throw(GraphEngineError(f"Could not open {secret_db}")),
    )
    st, body = site.call("GET", "/api/status")
    assert st == 500
    text = json.dumps(body)
    assert str(tmp_path) not in text
    assert "history.db" not in text

    secret_html = tmp_path / "secret" / "topology.html"
    site.app.output_html = secret_html
    orig_read_bytes = Path.read_bytes

    def _boom_read(self):
        if self == secret_html:
            raise OSError(13, f"Permission denied: '{secret_html}'")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _boom_read)
    st_page, page_text = site.call("GET", "/")
    assert st_page == 500
    assert str(tmp_path) not in page_text
    assert "Permission denied" not in page_text


def test_handler_timeout_and_sse_subscriber_cap(tmp_path):
    from src.web.server import BrokerCapacityError, EventBroker, _Handler

    assert isinstance(_Handler.timeout, (int, float))
    assert 0 < _Handler.timeout <= 60

    broker = EventBroker(max_queue=2, max_subscribers=2)
    q1 = broker.subscribe()
    q2 = broker.subscribe()
    with pytest.raises(BrokerCapacityError):
        broker.subscribe()
    broker.unsubscribe(q1)
    q3 = broker.subscribe()
    broker.unsubscribe(q2)
    broker.unsubscribe(q3)

    site = Site(tmp_path)
    server = create_server(
        "127.0.0.1", 0, data_dir=site.data, output_html=site.page, poll_fn=lambda: 0
    )
    server.app.broker = EventBroker(max_queue=2, max_subscribers=1)
    held = server.app.broker.subscribe()
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        st, hdrs, _body = _request(
            server.server_port, "GET", "/api/events/stream?max_events=1"
        )
        assert st == 503
        assert hdrs["X-Frame-Options"] == "DENY"
    finally:
        server.app.broker.unsubscribe(held)
        server.shutdown()
        server.server_close()
        thread.join(5)


def test_post_preflight_rejects_unauth_disallowed_and_bad_content_length_before_reading_body(
    tmp_path, monkeypatch
):
    import socket

    monkeypatch.setenv("OSPF_MONITOR_INGEST_TOKEN", "secret-tok")
    site = Site(tmp_path)
    server = create_server(
        "127.0.0.1", 0, data_dir=site.data, output_html=site.page, poll_fn=lambda: 0
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()

    def _raw_head_only(raw_req: bytes) -> int:
        with socket.create_connection(
            ("127.0.0.1", server.server_port), timeout=2.0
        ) as sock:
            sock.settimeout(2.0)
            sock.sendall(raw_req)
            resp = sock.recv(4096)
        status_line = resp.split(b"\r\n", 1)[0].decode("latin-1")
        return int(status_line.split(" ", 2)[1])

    try:
        # 1. Unauthenticated ingest with huge Content-Length -> immediate 401
        assert (
            _raw_head_only(
                b"POST /api/ingest/lsdb HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 10000000\r\n\r\n"
            )
            == 401
        )
        # 2. Disallowed POST /api/status with huge Content-Length -> immediate 405
        assert (
            _raw_head_only(
                b"POST /api/status HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: 10000000\r\n\r\n"
            )
            == 405
        )
        # 3. Oversized POST /api/poll (> 64 KiB) -> immediate 413
        assert (
            _raw_head_only(
                b"POST /api/poll HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: 100000\r\n\r\n"
            )
            == 413
        )
        # 4. Invalid Content-Length on authenticated ingest -> immediate 400
        assert (
            _raw_head_only(
                b"POST /api/ingest/lsdb HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Authorization: Bearer secret-tok\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: abc\r\n\r\n"
            )
            == 400
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def test_serve_honors_theme_and_output_flags_and_stops_syslog_when_bgpls_start_fails(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace

    import main as cli_main
    import src.realtime.bgpls_collector as bgp_mod
    import src.realtime.syslog_trigger as st_mod
    import src.web.server as web_server

    captured = {}
    server_closed = 0
    run_called = 0

    def _make_stub_server(*_args, **kwargs):
        captured.clear()
        captured.update(kwargs)

        def _close():
            nonlocal server_closed
            server_closed += 1

        return SimpleNamespace(
            server_port=8080,
            server_close=_close,
            app=SimpleNamespace(
                coordinator=SimpleNamespace(trigger=lambda *a, **k: None),
                ingest=SimpleNamespace(submit_lsdb=lambda *a, **k: None),
            ),
        )

    def _fake_run(_server):
        nonlocal run_called
        run_called += 1

    monkeypatch.setattr(cli_main, "load_settings", lambda *_a, **_k: {})
    monkeypatch.setattr(web_server, "create_server", _make_stub_server)
    monkeypatch.setattr(web_server, "run_server", _fake_run)

    # Sub-case 1: --theme and --output (.html) are honored; non-HTML --output falls back to OUTPUT_HTML
    custom_html = tmp_path / "custom.html"
    rc = cli_main.serve(
        cli_main.parse_args(
            ["--serve", "--theme", "dark", "--output", str(custom_html)]
        )
    )
    assert rc == cli_main.EXIT_OK
    assert captured["output_html"] == custom_html
    assert captured["options"].theme == "dark"
    assert captured["options"].theme_explicit is True
    assert run_called == 1
    assert server_closed == 1

    custom_png = tmp_path / "map.png"
    rc = cli_main.serve(cli_main.parse_args(["--serve", "--output", str(custom_png)]))
    assert rc == cli_main.EXIT_OK
    assert captured["output_html"] == cli_main.OUTPUT_HTML
    assert server_closed == 2

    # Sub-case 2: cleanup syslog_srv and server socket when BgpLsCollector.start() raises
    run_called = 0
    server_closed = 0
    syslog_started = 0
    syslog_stopped = 0

    class _StubSyslog:
        def __init__(self, _cfg, _cb):
            pass

        def start(self):
            nonlocal syslog_started
            syslog_started += 1

        def stop(self):
            nonlocal syslog_stopped
            syslog_stopped += 1

    class _FailingBgpLs:
        def __init__(self, _cfg, on_lsdb=None):
            pass

        def start(self):
            raise OSError("bind failed")

        def stop(self):
            raise AssertionError("stop() must not be called when start() failed")

    monkeypatch.setattr(
        cli_main,
        "load_settings",
        lambda *_a, **_k: {
            "realtime": {
                "syslog_trigger": {"enabled": True},
                "bgpls": {"enabled": True},
            }
        },
    )
    monkeypatch.setattr(st_mod, "SyslogTriggerServer", _StubSyslog)
    monkeypatch.setattr(bgp_mod, "BgpLsCollector", _FailingBgpLs)

    with pytest.raises(OSError, match="bind failed"):
        cli_main.serve(cli_main.parse_args(["--serve"]))
    assert syslog_started == 1
    assert syslog_stopped == 1
    assert server_closed == 1
    assert run_called == 0
