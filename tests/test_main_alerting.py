"""Unit tests for CLI alerting alignment and --test-telegram flag in ospf-topoviz."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

import main as cli
from src import TrackerError
from src.graph_engine import TopologyDiff
from src.notifier import TelegramConfig, TelegramNotifier


def test_test_telegram_flag_success(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="warning",
    )
    mock_notifier.send_alert.return_value = True

    monkeypatch.setattr(
        cli, "build_telegram_notifier", lambda settings=None: mock_notifier
    )

    code = cli.main(["--test-telegram"])
    assert code == cli.EXIT_OK
    assert mock_notifier.send_alert.called
    out = capsys.readouterr().out
    assert "Test alert successfully delivered" in out


def test_test_telegram_flag_disabled(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=False,
        bot_token="test_tok",
        chat_id="123456",
    )

    monkeypatch.setattr(
        cli, "build_telegram_notifier", lambda settings=None: mock_notifier
    )

    code = cli.main(["--test-telegram"])
    assert code == cli.EXIT_ERROR
    out = capsys.readouterr().out
    assert "Telegram alerting is disabled" in out


def test_test_telegram_flag_missing_creds(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="",
        chat_id="",
    )

    monkeypatch.setattr(
        cli, "build_telegram_notifier", lambda settings=None: mock_notifier
    )

    code = cli.main(["--test-telegram"])
    assert code == cli.EXIT_ERROR
    out = capsys.readouterr().out
    assert "bot_token or chat_id is missing" in out


def test_main_tracker_error_dispatches_critical_alert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
    )

    monkeypatch.setattr(
        cli, "build_telegram_notifier", lambda settings=None: mock_notifier
    )

    def fail_run(args, notifier=None):
        raise TrackerError("Simulated unrecoverable seed error")

    monkeypatch.setattr(cli, "run", fail_run)

    code = cli.main(["--dry-run"])
    assert code == cli.EXIT_ERROR
    assert mock_notifier.send_alert.called
    call_args = mock_notifier.send_alert.call_args
    assert call_args.kwargs.get("title") == "OSPF Pipeline Aborted"
    assert call_args.kwargs.get("level") == "critical"
    assert "Simulated unrecoverable seed error" in call_args.kwargs.get("message")


def test_main_unexpected_error_dispatches_critical_alert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
    )

    monkeypatch.setattr(
        cli, "build_telegram_notifier", lambda settings=None: mock_notifier
    )

    def crash_run(args, notifier=None):
        raise RuntimeError("Unexpected pipeline crash")

    monkeypatch.setattr(cli, "run", crash_run)

    code = cli.main(["--dry-run"])
    assert code == cli.EXIT_UNEXPECTED
    assert mock_notifier.send_alert.called
    call_args = mock_notifier.send_alert.call_args
    assert call_args.kwargs.get("title") == "OSPF Pipeline Crash"
    assert call_args.kwargs.get("level") == "critical"


def test_dispatch_alerts_in_sync_sends_info_heartbeat() -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="info",
    )

    diff = TopologyDiff(
        added_nodes=set(),
        removed_nodes=set(),
        added_edges=set(),
        removed_edges=set(),
        findings=[],
        baseline_updated=True,
    )
    graph = {
        "nodes": [{"id": "1.1.1.1"}],
        "edges": [{"source": "1.1.1.1", "target": "2.2.2.2"}],
    }

    cli.dispatch_alerts(
        settings={},
        diff=diff,
        graph=graph,
        notifier=mock_notifier,
    )

    assert mock_notifier.send_alert.called
    call_args = mock_notifier.send_alert.call_args
    assert call_args.kwargs.get("title") == "OSPF Topology In Sync"
    assert call_args.kwargs.get("level") == "info"
    assert "1 router(s)" in call_args.kwargs.get("message")


def test_dispatch_alerts_info_findings_only_routes_to_heartbeat() -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="warning",
    )

    diff = TopologyDiff(
        added_nodes=set(),
        removed_nodes=set(),
        added_edges=set(),
        removed_edges=set(),
        findings=[
            {
                "category": "route",
                "kind": "STALE ROUTE",
                "severity": "info",
                "router": "10.255.255.10",
                "subject": "10.0.98.32/30",
                "message": "10.0.98.32/30: stale route in RIB",
            }
        ],
        baseline_updated=True,
    )
    graph = {
        "nodes": [{"id": "1.1.1.1"}],
        "edges": [{"source": "1.1.1.1", "target": "2.2.2.2"}],
    }

    cli.dispatch_alerts(
        settings={},
        diff=diff,
        graph=graph,
        notifier=mock_notifier,
    )

    assert mock_notifier.send_alert.called
    call_args = mock_notifier.send_alert.call_args
    assert call_args.kwargs.get("title") == "OSPF Topology In Sync"
    assert call_args.kwargs.get("level") == "info"
    assert "0 anomalies" in call_args.kwargs.get("message")


def test_dispatch_alerts_dict_warning_finding() -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="warning",
    )

    diff = TopologyDiff(
        added_nodes=set(),
        removed_nodes=set(),
        added_edges=set(),
        removed_edges=set(),
        findings=[
            {
                "category": "neighbor",
                "kind": "ADJ_LOADING",
                "severity": "warning",
                "router": "10.255.255.1",
                "subject": "10.255.255.2",
                "message": "Neighbor 10.255.255.2 stuck in Loading state",
            }
        ],
        baseline_updated=True,
    )
    graph = {"nodes": [], "edges": []}

    cli.dispatch_alerts(
        settings={},
        diff=diff,
        graph=graph,
        notifier=mock_notifier,
    )

    assert mock_notifier.send_alert.called
    call_args = mock_notifier.send_alert.call_args
    assert call_args.kwargs.get("title") == "OSPF Topology Anomaly Detected"
    assert call_args.kwargs.get("level") == "warning"
    assert "Neighbor 10.255.255.2 stuck in Loading state" in call_args.kwargs.get(
        "message"
    )


def test_dispatch_alerts_dict_critical_finding() -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="warning",
    )

    diff = TopologyDiff(
        added_nodes=set(),
        removed_nodes=set(),
        added_edges=set(),
        removed_edges=set(),
        findings=[
            {
                "category": "neighbor",
                "kind": "ADJ_DOWN",
                "severity": "critical",
                "router": "10.255.255.1",
                "subject": "10.255.255.3",
                "message": "Adjacency down with 10.255.255.3",
            }
        ],
        baseline_updated=True,
    )
    graph = {"nodes": [], "edges": []}

    cli.dispatch_alerts(
        settings={},
        diff=diff,
        graph=graph,
        notifier=mock_notifier,
    )

    assert mock_notifier.send_alert.called
    call_args = mock_notifier.send_alert.call_args
    assert call_args.kwargs.get("title") == "OSPF Topology Anomaly Detected"
    assert call_args.kwargs.get("level") == "critical"
    assert "Adjacency down with 10.255.255.3" in call_args.kwargs.get("message")


def test_dispatch_alerts_in_sync_with_digraph() -> None:
    import networkx as nx

    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="info",
    )

    diff = TopologyDiff(
        added_nodes=set(),
        removed_nodes=set(),
        added_edges=set(),
        removed_edges=set(),
        findings=[],
        baseline_updated=True,
    )

    dg = nx.DiGraph()
    dg.add_node("1.1.1.1")
    dg.add_node("2.2.2.2")
    dg.add_edge("1.1.1.1", "2.2.2.2")

    cli.dispatch_alerts(
        settings={},
        diff=diff,
        graph=dg,
        notifier=mock_notifier,
    )

    assert mock_notifier.send_alert.called
    call_args = mock_notifier.send_alert.call_args
    assert call_args.kwargs.get("title") == "OSPF Topology In Sync"
    assert call_args.kwargs.get("level") == "info"
    assert "2 router(s), 1 link(s) active" in call_args.kwargs.get("message")


def test_dispatch_alerts_triggers_on_changed_metrics() -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="warning",
    )

    diff = TopologyDiff(
        baseline_available=True,
        changed_metrics=[
            {
                "source": "1.1.1.1",
                "target": "2.2.2.2",
                "old_metric": 10,
                "new_metric": 100,
                "area": "0.0.0.0",
            }
        ],
        baseline_updated=True,
    )
    graph = {"nodes": [{"id": "1.1.1.1"}, {"id": "2.2.2.2"}], "edges": []}

    cli.dispatch_alerts(
        settings={},
        diff=diff,
        graph=graph,
        notifier=mock_notifier,
    )

    assert mock_notifier.send_alert.called
    call_args = mock_notifier.send_alert.call_args
    assert call_args.kwargs.get("title") == "OSPF Topology Changed"
    assert call_args.kwargs.get("level") == "warning"
    assert "Changed metrics: 1" in call_args.kwargs.get("message")


def test_dispatch_alerts_triggers_on_flag_prefix_and_te_diffs() -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="warning",
    )

    diff = TopologyDiff(
        baseline_available=True,
        changed_node_flags=[
            {
                "id": "1.1.1.1",
                "label": "1.1.1.1",
                "attribute": "max_metric",
                "old": False,
                "new": True,
                "areas": ["0.0.0.0"],
            }
        ],
        changed_prefixes=[
            {
                "action": "added",
                "prefix": "10.99.0.0/24",
                "router": "1.1.1.1",
                "kind": "stub",
                "subtype": None,
                "area": "0.0.0.0",
                "old_metric": None,
                "new_metric": 1,
            }
        ],
        changed_te=[
            {
                "source": "1.1.1.1",
                "target": "2.2.2.2",
                "area": "0.0.0.0",
                "local_ip": "10.0.0.1",
                "remote_ip": "10.0.0.2",
                "changes": {"srlgs": {"old": [], "new": [100]}},
            }
        ],
        baseline_updated=True,
    )
    graph = {"nodes": [{"id": "1.1.1.1"}], "edges": []}

    cli.dispatch_alerts(
        settings={},
        diff=diff,
        graph=graph,
        notifier=mock_notifier,
    )

    assert mock_notifier.send_alert.called
    call_args = mock_notifier.send_alert.call_args
    assert call_args.kwargs.get("title") == "OSPF Topology Changed"
    assert call_args.kwargs.get("level") == "warning"
    msg = call_args.kwargs.get("message")
    assert "Changed flags: 1" in msg
    assert "Changed prefixes: 1" in msg
    assert "Changed TE: 1" in msg


def test_settings_example_parses_cleanly_into_guard_and_visual_options() -> None:
    from pathlib import Path
    import yaml
    from src.graph_engine import GuardConfig
    from src.visualizer import VisualOptions

    raw = yaml.safe_load(
        Path("config/settings.yaml.example").read_text(encoding="utf-8")
    )
    guard_cfg = GuardConfig.from_settings(raw.get("guard"))
    vis_cfg = VisualOptions.from_settings(raw.get("visualization"))

    assert "min_node_retention" in (raw.get("guard") or {})
    assert guard_cfg.min_node_retention == pytest.approx(
        raw["guard"]["min_node_retention"]
    )
    assert "rankdir" in (raw.get("visualization") or {})
    assert vis_cfg.rankdir == raw["visualization"]["rankdir"]
    assert "show_interfaces" in (raw.get("visualization") or {})
    assert vis_cfg.show_interfaces is raw["visualization"]["show_interfaces"]
    assert "cost_weighted_lines" in (raw.get("visualization") or {})
    assert vis_cfg.cost_weighted_lines is raw["visualization"]["cost_weighted_lines"]


def test_legacy_guard_and_visual_config_aliases_fallback() -> None:
    from src.graph_engine import GuardConfig
    from src.visualizer import VisualOptions

    guard_cfg = GuardConfig.from_settings({"min_known_ratio": 0.65})
    assert guard_cfg.min_node_retention == pytest.approx(0.65)

    vis_cfg = VisualOptions.from_settings({"direction": "LR", "show_addresses": False})
    assert vis_cfg.rankdir == "LR"
    assert vis_cfg.show_interfaces is False


def test_dry_run_pipeline_does_not_dispatch_alerts(tmp_path, monkeypatch) -> None:
    cfg = tmp_path / "settings.yaml"
    cfg.write_text("alerting:\n  enabled: true\n", encoding="utf-8")
    monkeypatch.setattr(cli, "DATA_DIR", tmp_path / "data")
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="warning",
    )
    mock_notifier.send_alert.return_value = True

    rc = cli.run(
        cli.parse_args(
            [
                "--config",
                str(cfg),
                "--replay",
                "samples/vyos",
                "--dry-run",
                "--output",
                str(tmp_path / "topology.html"),
            ]
        ),
        notifier=mock_notifier,
    )
    assert rc == cli.EXIT_OK
    assert not mock_notifier.send_alert.called


def test_dispatch_alerts_distinguishes_dry_run_from_guard_tripped() -> None:
    mock_notifier = MagicMock(spec=TelegramNotifier)
    mock_notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="warning",
    )
    mock_notifier.send_alert.return_value = True
    graph = {"nodes": [{"id": "1.1.1.1"}], "edges": []}

    dry_diff = TopologyDiff(baseline_updated=False, suspect_reasons=[])
    cli.dispatch_alerts(settings={}, diff=dry_diff, graph=graph, notifier=mock_notifier)
    dry_kwargs = mock_notifier.send_alert.call_args.kwargs
    assert dry_kwargs.get("level") == "info"
    assert dry_kwargs.get("title") == "OSPF Topology In Sync"
    assert "guard threshold tripped" not in dry_kwargs.get("message", "")

    mock_notifier.send_alert.reset_mock()
    guard_diff = TopologyDiff(
        baseline_updated=False, suspect_reasons=["lost 50% of nodes"]
    )
    cli.dispatch_alerts(
        settings={}, diff=guard_diff, graph=graph, notifier=mock_notifier
    )
    assert mock_notifier.send_alert.called
    kwargs = mock_notifier.send_alert.call_args.kwargs
    assert kwargs.get("level") == "critical"
    assert "guard threshold tripped" in kwargs.get("message", "")


def test_main_crash_and_abort_dispatch_to_webhooks_via_dispatcher(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml

    from src.notifier.webhook import WebhookNotifier

    monkeypatch.delenv("TELEGRAM_ENABLED", raising=False)
    cfg = tmp_path / "settings.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "alerting": {
                    "enabled": True,
                    "telegram": {"enabled": False},
                    "webhooks": [
                        {
                            "name": "noc",
                            "enabled": True,
                            "url": "https://hooks.example.test/1",
                            "events": ["link_down"],
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )

    sent: list[dict] = []

    def fake_send(self, title, message, level="warning", **kwargs):
        sent.append({"title": title, "message": message, "level": level})
        return True

    monkeypatch.setattr(WebhookNotifier, "send_alert", fake_send)

    def fail_tracker(args, notifier=None):
        raise TrackerError("seed down")

    monkeypatch.setattr(cli, "run", fail_tracker)
    assert cli.main(["--config", str(cfg), "--dry-run"]) == cli.EXIT_ERROR

    def fail_crash(args, notifier=None):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "run", fail_crash)
    assert cli.main(["--config", str(cfg), "--dry-run"]) == cli.EXIT_UNEXPECTED

    assert len(sent) == 2
    assert sent[0]["title"] == "OSPF Pipeline Aborted"
    assert sent[0]["level"] == "critical"
    assert sent[1]["title"] == "OSPF Pipeline Crash"
    assert sent[1]["level"] == "critical"


def test_build_telegram_notifier_respects_master_toggle_and_does_not_mutate_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from copy import deepcopy

    monkeypatch.delenv("TELEGRAM_ENABLED", raising=False)
    settings = {
        "alerting": {
            "enabled": False,
            "min_severity": "critical",
            "cooldown_seconds": 60,
            "telegram": {"enabled": True, "bot_token": "t", "chat_id": "1"},
        }
    }
    original = deepcopy(settings)
    tg = cli.build_telegram_notifier(settings)
    assert tg.config.enabled is False
    assert settings == original

    settings2 = {
        "alerting": {
            "enabled": True,
            "min_severity": "critical",
            "telegram": {},
        }
    }
    cli.build_telegram_notifier(settings2)
    assert settings2["alerting"]["telegram"] == {}


def test_dry_run_without_output_does_not_overwrite_live_html_or_image(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "settings.yaml"
    cfg.write_text("alerting:\n  enabled: false\n", encoding="utf-8")
    live_html = tmp_path / "live.html"
    live_img = tmp_path / "live.png"
    live_html.write_text("LIVE HTML", encoding="utf-8")
    live_img.write_bytes(b"LIVE PNG")
    monkeypatch.setattr(cli, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(cli, "OUTPUT_HTML", live_html)
    monkeypatch.setattr(cli, "OUTPUT_IMAGE", live_img)

    rc = cli.run(
        cli.parse_args(["--config", str(cfg), "--replay", "samples/vyos", "--dry-run"])
    )
    assert rc == cli.EXIT_OK
    assert live_html.read_text(encoding="utf-8") == "LIVE HTML"
    assert live_img.read_bytes() == b"LIVE PNG"


def test_dry_run_with_explicit_png_output_does_not_overwrite_live_html(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "settings.yaml"
    cfg.write_text("alerting:\n  enabled: false\n", encoding="utf-8")
    live_html = tmp_path / "live.html"
    preview_png = tmp_path / "preview.png"
    live_html.write_text("LIVE HTML", encoding="utf-8")
    monkeypatch.setattr(cli, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(cli, "OUTPUT_HTML", live_html)

    real_render = cli.TopologyVisualizer.render

    def fake_render(self, graph, diff, highlight=None, **kw):
        if self.interactive:
            return real_render(self, graph, diff, highlight, **kw)
        self.output_path.write_bytes(b"PREVIEW PNG")
        return self.output_path

    monkeypatch.setattr(cli.TopologyVisualizer, "render", fake_render)

    rc = cli.run(
        cli.parse_args(
            [
                "--config",
                str(cfg),
                "--replay",
                "samples/vyos",
                "--dry-run",
                "--output",
                str(preview_png),
            ]
        )
    )
    assert rc == cli.EXIT_OK
    assert preview_png.read_bytes() == b"PREVIEW PNG"
    assert live_html.read_text(encoding="utf-8") == "LIVE HTML"


def test_dry_run_with_explicit_html_output_writes_only_explicit_path(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "settings.yaml"
    cfg.write_text("alerting:\n  enabled: false\n", encoding="utf-8")
    live_html = tmp_path / "live.html"
    preview_html = tmp_path / "preview.html"
    live_html.write_text("LIVE HTML", encoding="utf-8")
    monkeypatch.setattr(cli, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(cli, "OUTPUT_HTML", live_html)

    rc = cli.run(
        cli.parse_args(
            [
                "--config",
                str(cfg),
                "--replay",
                "samples/vyos",
                "--dry-run",
                "--output",
                str(preview_html),
            ]
        )
    )
    assert rc == cli.EXIT_OK
    assert preview_html.is_file() and "<!DOCTYPE html>" in preview_html.read_text(
        encoding="utf-8"
    )
    assert live_html.read_text(encoding="utf-8") == "LIVE HTML"


def test_cli_dispatches_alerts_after_releasing_poll_lock(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.poller import PollLock

    cfg = tmp_path / "settings.yaml"
    cfg.write_text("alerting:\n  enabled: true\n", encoding="utf-8")
    data_dir = tmp_path / "data"
    monkeypatch.setattr(cli, "DATA_DIR", data_dir)
    monkeypatch.setattr(cli, "OUTPUT_HTML", tmp_path / "live.html")
    monkeypatch.setattr(cli, "OUTPUT_IMAGE", tmp_path / "live.png")

    observed: list[tuple[bool, bool]] = []
    notifier = MagicMock(spec=TelegramNotifier)
    notifier.config = TelegramConfig(
        enabled=True,
        bot_token="test_tok",
        chat_id="123456",
        min_severity="info",
    )

    def send_check(**kwargs) -> bool:
        lock_path = data_dir / ".poll.lock"
        held = PollLock.is_held(lock_path)
        probe = PollLock(lock_path)
        acquired = probe.acquire()
        if acquired:
            probe.release()
        observed.append((held, acquired))
        return True

    notifier.send_alert.side_effect = send_check

    rc = cli.run(
        cli.parse_args(
            [
                "--config",
                str(cfg),
                "--replay",
                "samples/vyos",
                "--output",
                str(tmp_path / "topology.html"),
            ]
        ),
        notifier=notifier,
    )
    assert rc == cli.EXIT_OK
    assert len(observed) == 1
    assert observed[0] == (False, True)


def test_test_telegram_flag_succeeds_when_min_severity_is_critical_and_sets_target_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    notifier = TelegramNotifier(
        TelegramConfig(
            enabled=True,
            bot_token="123:TEST",
            chat_id="456",
            min_severity="critical",
            cooldown_seconds=0,
        )
    )
    captured: list[dict] = []

    def _fake_http(endpoint: str, data=None, headers=None, timeout=10):
        captured.append({"endpoint": endpoint, "payload": json.loads(data.decode())})
        return {"ok": True}

    monkeypatch.setattr(notifier, "_http_request", _fake_http)
    monkeypatch.setattr(cli, "build_telegram_notifier", lambda settings=None: notifier)
    assert cli.main(["--test-telegram"]) == cli.EXIT_OK
    assert len(captured) == 1
    text = captured[0]["payload"]["text"]
    assert "Manual CLI" in text
    assert "Operational" in text


def test_cli_test_alerts_tests_all_enabled_sinks_and_returns_exit_code(
    tmp_path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    import json

    import yaml

    from src.notifier.loki import LokiExporter
    from src.notifier.webhook import WebhookNotifier

    for var in (
        "TELEGRAM_ENABLED",
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_CHAT_ID",
        "OSPF_MONITOR_WEBHOOK_URL",
        "OSPF_MONITOR_LOKI_URL",
        "OSPF_MONITOR_LOKI_TOKEN",
        "OSPF_MONITOR_LOKI_USERNAME",
        "OSPF_MONITOR_LOKI_PASSWORD",
    ):
        monkeypatch.delenv(var, raising=False)

    # Sub-case A: no enabled sinks
    cfg_off = tmp_path / "off.yaml"
    cfg_off.write_text(yaml.safe_dump({"alerting": {"enabled": False}}))
    assert cli.main(["--test-alerts", "--config", str(cfg_off)]) == cli.EXIT_ERROR
    out_off = capsys.readouterr().out.lower()
    assert "no alerting sinks" in out_off

    # Sub-case B: all enabled sinks pass
    events_log = tmp_path / "events.jsonl"
    cfg_on = tmp_path / "on.yaml"
    cfg_on.write_text(
        yaml.safe_dump(
            {
                "alerting": {
                    "enabled": True,
                    "telegram": {
                        "enabled": True,
                        "bot_token": "123:TEST",
                        "chat_id": "456",
                    },
                    "webhooks": [
                        {
                            "name": "noc",
                            "enabled": True,
                            "url": "https://hooks.example.test/noc",
                        }
                    ],
                    "loki": {
                        "enabled": True,
                        "url": "http://loki.local/loki/api/v1/push",
                    },
                    "event_log": {"enabled": True, "path": str(events_log)},
                }
            }
        )
    )
    monkeypatch.setattr(TelegramNotifier, "send_alert", lambda self, **kw: True)
    monkeypatch.setattr(WebhookNotifier, "send_alert", lambda self, **kw: True)
    monkeypatch.setattr(LokiExporter, "export_events", lambda self, evs: True)
    assert cli.main(["--test-alerts", "--config", str(cfg_on)]) == cli.EXIT_OK
    out_on = capsys.readouterr().out
    for label in ("telegram", "webhook:noc", "loki", "event_log"):
        assert f"[PASS] {label}" in out_on
    lines = [json.loads(ln) for ln in events_log.read_text().splitlines()]
    assert len(lines) == 1
    assert lines[0]["event_type"] == "test_alert"

    # Sub-case C: webhook fails while loki succeeds (no short-circuit)
    monkeypatch.setattr(WebhookNotifier, "send_alert", lambda self, **kw: False)
    assert cli.main(["--test-alerts", "--config", str(cfg_on)]) == cli.EXIT_ERROR
    out_mixed = capsys.readouterr().out
    assert "[FAIL] webhook:noc" in out_mixed
    assert "[PASS] loki" in out_mixed
