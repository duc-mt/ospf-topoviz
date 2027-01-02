"""Multi-sink alert & event dispatcher coordinating Telegram, webhooks, Loki, Zabbix, and JSONL logs."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from src.events import TopologyEvent
from src.notifier.base import BaseNotifier, alerting_master_disabled
from src.notifier.event_log import EventLogConfig, EventLogExporter
from src.notifier.loki import LokiConfig, LokiExporter
from src.notifier.telegram import TelegramConfig, TelegramNotifier
from src.notifier.webhook import WebhookConfig, WebhookNotifier
from src.notifier.zabbix import ZabbixConfig, ZabbixExporter

logger = logging.getLogger("ospf_tracker.notifier.dispatcher")


@dataclass
class NotifierDispatcher:
    """Dispatch alerts and normalized events across all configured sinks with fault isolation."""

    telegram: TelegramNotifier | None = None
    webhooks: list[WebhookNotifier] = field(default_factory=list)
    loki: LokiExporter | None = None
    zabbix: ZabbixExporter | None = None
    event_log: EventLogExporter | None = None

    @classmethod
    def from_settings(
        cls,
        settings: dict[str, Any] | None,
        telegram: TelegramNotifier | None = None,
        *,
        state_dir: Any = None,
    ) -> NotifierDispatcher:
        """Build all configured notifiers and exporters from ``settings["alerting"]``."""
        settings = settings or {}
        alerting = settings.get("alerting") or {}
        if not isinstance(alerting, dict):
            alerting = {}

        master_disabled = alerting_master_disabled(alerting)
        if telegram is None:
            tg_dict = (
                dict(alerting.get("telegram") or {})
                if isinstance(alerting.get("telegram"), dict)
                else {}
            )
            for key in ("min_severity", "cooldown_seconds"):
                if key in alerting and key not in tg_dict:
                    tg_dict[key] = alerting[key]
            if master_disabled:
                tg_dict["enabled"] = False
            elif "enabled" in alerting and "enabled" not in tg_dict:
                tg_dict["enabled"] = alerting["enabled"]
            if state_dir is not None and not tg_dict.get("cooldown_state_path"):
                from pathlib import Path

                tg_dict["cooldown_state_path"] = (
                    Path(state_dir) / ".telegram_cooldown.json"
                )
            telegram = TelegramNotifier(TelegramConfig.from_dict(tg_dict))

        if master_disabled:
            return cls(
                telegram=telegram,
                webhooks=[],
                loki=None,
                zabbix=None,
                event_log=None,
            )

        webhooks: list[WebhookNotifier] = []
        raw_wh = alerting.get("webhooks") or ()
        if isinstance(raw_wh, list):
            dict_entries = [e for e in raw_wh if isinstance(e, dict)]
            allow_env = len(dict_entries) == 1
            for entry in dict_entries:
                webhooks.append(
                    WebhookNotifier(
                        WebhookConfig.from_dict(entry, allow_env_fallback=allow_env)
                    )
                )

        loki = (
            LokiExporter(LokiConfig.from_dict(alerting.get("loki")))
            if isinstance(alerting.get("loki"), dict)
            else None
        )
        zabbix = (
            ZabbixExporter(ZabbixConfig.from_dict(alerting.get("zabbix")))
            if isinstance(alerting.get("zabbix"), dict)
            else None
        )
        event_log = (
            EventLogExporter(EventLogConfig.from_dict(alerting.get("event_log")))
            if isinstance(alerting.get("event_log"), dict)
            else None
        )
        return cls(
            telegram=telegram,
            webhooks=webhooks,
            loki=loki,
            zabbix=zabbix,
            event_log=event_log,
        )

    def has_alert_sinks(self) -> bool:
        """True if Telegram or at least one webhook is enabled."""
        tg_on = bool(self.telegram and self.telegram.config.enabled)
        return tg_on or any(w.config.enabled for w in self.webhooks)

    def dispatch_alert(
        self,
        title: str,
        message: str,
        level: str = "warning",
        attachment_path: str | None = None,
        metadata: dict[str, Any] | None = None,
        events: Sequence[TopologyEvent] = (),
    ) -> None:
        """Send an alert to enabled Telegram and matching Webhook notifiers concurrently without raising."""
        sinks: list[BaseNotifier] = []
        if self.telegram is not None and self.telegram.config.enabled:
            sinks.append(self.telegram)
        for wh in self.webhooks:
            if wh.config.enabled and wh.matches_events(events, level=level):
                sinks.append(wh)

        def _send_one(sink: BaseNotifier) -> None:
            try:
                sink.send_alert(
                    title=title,
                    message=message,
                    level=level,
                    attachment_path=attachment_path,
                    metadata=metadata,
                )
            except Exception as exc:  # noqa: BLE001 - sink failure must never abort sibling sinks
                logger.warning(
                    "Notification sink %s failed: %s", type(sink).__name__, exc
                )

        if len(sinks) == 1:
            _send_one(sinks[0])
        elif len(sinks) > 1:
            with ThreadPoolExecutor(
                max_workers=min(len(sinks), 8), thread_name_prefix="ospf-alert"
            ) as pool:
                futures = [pool.submit(_send_one, sink) for sink in sinks]
                for fut in futures:
                    fut.result()

    def export_events(self, events: Sequence[TopologyEvent]) -> None:
        """Push accepted ``TopologyEvent`` items to Loki, Zabbix Trapper, and JSONL logs concurrently."""
        if not events:
            return
        active: list[tuple[str, Any]] = [
            (name, exporter)
            for name, exporter in (
                ("loki", self.loki),
                ("zabbix", self.zabbix),
                ("event_log", self.event_log),
            )
            if exporter is not None and exporter.config.enabled
        ]

        def _export_one(name: str, exporter: Any) -> None:
            try:
                exporter.export_events(events)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Exporter %s failed: %s", name, exc)

        if len(active) == 1:
            _export_one(*active[0])
        elif len(active) > 1:
            with ThreadPoolExecutor(
                max_workers=min(len(active), 4), thread_name_prefix="ospf-export"
            ) as pool:
                futures = [
                    pool.submit(_export_one, name, exporter)
                    for name, exporter in active
                ]
                for fut in futures:
                    fut.result()

    def test_all_sinks(self) -> list[tuple[str, bool, str]]:
        """Send a test alert or synthetic event to every enabled sink without short-circuiting."""
        results: list[tuple[str, bool, str]] = []
        if self.telegram is not None and self.telegram.config.enabled:
            if not self.telegram.config.bot_token or not self.telegram.config.chat_id:
                results.append(("telegram", False, "missing bot_token or chat_id"))
            else:
                sev = (
                    self.telegram.config.min_severity
                    if self.telegram.config.min_severity
                    in ("info", "warning", "critical")
                    else "warning"
                )
                try:
                    ok = bool(
                        self.telegram.send_alert(
                            title="Manual Test Alert",
                            message="Alerting pipeline test triggered manually via --test-alerts.",
                            level=sev,
                            metadata={
                                "target": "Manual CLI",
                                "footer": "Status: Operational",
                            },
                        )
                    )
                    results.append(("telegram", ok, "delivered" if ok else "failed"))
                except Exception as exc:  # noqa: BLE001
                    results.append(("telegram", False, str(exc)))

        for wh in self.webhooks:
            if not wh.config.enabled:
                continue
            label = f"webhook:{wh.config.name}"
            sev = (
                wh.config.min_severity
                if wh.config.min_severity in ("info", "warning", "critical")
                else "warning"
            )
            try:
                ok = bool(
                    wh.send_alert(
                        title="Manual Test Alert",
                        message="Alerting pipeline test triggered manually via --test-alerts.",
                        level=sev,
                        metadata={"target": "Manual CLI"},
                    )
                )
                results.append((label, ok, "delivered" if ok else "failed"))
            except Exception as exc:  # noqa: BLE001
                results.append((label, False, str(exc)))

        test_event = TopologyEvent(
            event_id="test-alert:1",
            run_id="test-alert",
            timestamp=datetime.now(UTC).isoformat(),
            event_type="test_alert",
            event_name="test",
            object_status="ok",
            severity="info",
            object_id="ospf-topoviz",
            detected_by="cli",
            area="0.0.0.0",
            summary="Manual test alert triggered via --test-alerts.",
            details={"source": "--test-alerts"},
        )
        for name, exporter in (
            ("loki", self.loki),
            ("zabbix", self.zabbix),
            ("event_log", self.event_log),
        ):
            if exporter is None or not exporter.config.enabled:
                continue
            try:
                raw_ok = exporter.export_events([test_event])
                ok = raw_ok > 0 if name == "event_log" else bool(raw_ok)
                results.append((name, ok, "delivered" if ok else "failed"))
            except Exception as exc:  # noqa: BLE001
                results.append((name, False, str(exc)))
        return results


def _finding_severity(finding: Any) -> str:
    """Safely extract severity string from finding dict or object."""
    if isinstance(finding, dict):
        return str(finding.get("severity") or "").strip().lower()
    return str(getattr(finding, "severity", "") or "").strip().lower()


def _finding_text(finding: Any) -> str:
    """Safely extract message or title from finding dict or object."""
    if isinstance(finding, dict):
        return str(
            finding.get("message")
            or finding.get("title")
            or finding.get("kind")
            or str(finding)
        )
    return str(
        getattr(finding, "message", None)
        or getattr(finding, "title", None)
        or str(finding)
    )


def dispatch_topology_alerts(
    dispatcher: NotifierDispatcher,
    diff: Any,
    graph: Any,
    *,
    image_path: str | None = None,
    events: Sequence[TopologyEvent] = (),
    send_in_sync_heartbeat: bool = True,
) -> None:
    """Export accepted events and dispatch topology diff/anomaly/guard alerts via ``dispatcher``."""
    if events and diff.baseline_updated:
        dispatcher.export_events(events)

    if not dispatcher.has_alert_sinks():
        return

    changes = []
    if diff.added_nodes:
        changes.append(f"Added nodes: {len(diff.added_nodes)}")
    if diff.removed_nodes:
        changes.append(f"Removed nodes: {len(diff.removed_nodes)}")
    if diff.added_edges:
        changes.append(f"Added links: {len(diff.added_edges)}")
    if diff.removed_edges:
        changes.append(f"Removed links: {len(diff.removed_edges)}")
    if diff.changed_metrics:
        changes.append(f"Changed metrics: {len(diff.changed_metrics)}")
    changed_flags = getattr(diff, "changed_node_flags", None) or []
    if changed_flags:
        changes.append(f"Changed flags: {len(changed_flags)}")
    changed_prefixes = getattr(diff, "changed_prefixes", None) or []
    if changed_prefixes:
        changes.append(f"Changed prefixes: {len(changed_prefixes)}")
    changed_te = getattr(diff, "changed_te", None) or []
    if changed_te:
        changes.append(f"Changed TE: {len(changed_te)}")

    findings = diff.findings or []
    critical_findings = [f for f in findings if _finding_severity(f) == "critical"]
    warning_findings = [f for f in findings if _finding_severity(f) == "warning"]
    has_anomalies = bool(critical_findings or warning_findings)

    guard_tripped = bool(diff.suspect_reasons) and not diff.baseline_updated
    if changes or has_anomalies or guard_tripped:
        level = "critical" if (critical_findings or guard_tripped) else "warning"
        title = (
            "OSPF Topology Anomaly Detected"
            if has_anomalies
            else "OSPF Topology Changed"
        )

        summary_lines = []
        if guard_tripped:
            summary_lines.append("⚠️ Baseline NOT updated (guard threshold tripped)")
        if changes:
            summary_lines.append("Topology diff: " + ", ".join(changes))
        if critical_findings:
            summary_lines.append(f"Critical findings ({len(critical_findings)}):")
            for f in critical_findings[:3]:
                summary_lines.append(f" - {_finding_text(f)}")
        if warning_findings:
            summary_lines.append(f"Warnings ({len(warning_findings)}):")
            for f in warning_findings[:3]:
                summary_lines.append(f" - {_finding_text(f)}")

        message = "\n".join(summary_lines) or title
        metadata = {
            "target": "OSPF Backbone",
            "hint": "Check OSPF TopoViz explorer HTML for complete details.",
        }

        dispatcher.dispatch_alert(
            title=title,
            message=message,
            level=level,
            attachment_path=image_path,
            metadata=metadata,
            events=events,
        )
    elif send_in_sync_heartbeat:
        if hasattr(graph, "number_of_nodes") and hasattr(graph, "number_of_edges"):
            node_count = graph.number_of_nodes()
            edge_count = graph.number_of_edges()
        elif isinstance(graph, dict):
            node_count = len(graph.get("nodes", []))
            edge_count = len(graph.get("edges", []))
        else:
            node_count = len(getattr(graph, "nodes", []))
            edge_count = len(getattr(graph, "edges", []))
        dispatcher.dispatch_alert(
            title="OSPF Topology In Sync",
            message=(
                f"OSPF topology verified: {node_count} router(s), "
                f"{edge_count} link(s) active. Baseline in sync, 0 anomalies."
            ),
            level="info",
            metadata={
                "target": "OSPF Backbone",
                "hint": "Topology diagram and baseline snapshot updated.",
            },
            events=events,
        )
