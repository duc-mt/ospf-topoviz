"""
==============================================================================
Module Name:   graph_engine.py
Description:   Source module graph_engine.py.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-10
Version:       1.0.0
License:       MIT
==============================================================================
Usage:         python3 graph_engine.py [options]
Notes:         Requires Python 3.8+
==============================================================================
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import networkx as nx

from src import (
    DEFAULT_JSONL_BACKUPS,
    DEFAULT_JSONL_MAX_BYTES,
    TrackerError,
    append_jsonl_locked,
    atomic_write_text,
    node_sort_key,
)
from src.correlation import CRITICAL, area_key, correlate
from src.events import TopologyEvent, diff_to_events
from src.vendors.base import SourceDetail

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1


class GraphEngineError(TrackerError):
    """Raised when the graph cannot be built or its state cannot be saved."""


def display_name(node_id: str, attrs: dict[str, Any]) -> str:
    """Human-friendly node name: the router ID, or ``net <prefix>`` for transit networks."""
    if attrs.get("type") == "network":
        return f"net {attrs.get('prefix') or attrs.get('address') or node_id}"
    return str(node_id)


def graph_to_payload(graph: nx.DiGraph) -> dict[str, Any]:
    """The state-file form of a graph (``current_state.json``): schema version, metadata, nodes and edges."""
    return {
        "schema_version": SCHEMA_VERSION,
        "metadata": dict(graph.graph),
        "nodes": [
            {"id": n, **graph.nodes[n]} for n in sorted(graph.nodes, key=node_sort_key)
        ],
        "edges": [
            {"source": u, "target": v, **graph.edges[u, v]}
            for u, v in sorted(
                graph.edges,
                key=lambda e: (node_sort_key(e[0]), node_sort_key(e[1])),
            )
        ],
    }


def graph_from_payload(payload: dict[str, Any]) -> nx.DiGraph:
    """Rebuild a graph from its state-file form.

    Raises:
        ValueError: If the schema version is not the one this code reads.
        KeyError, TypeError, AttributeError: If the payload is malformed.
    """
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(
            f"unsupported schema_version {payload.get('schema_version')!r}"
        )
    graph = nx.DiGraph(**dict(payload.get("metadata") or {}))
    for node in payload["nodes"]:
        attrs = dict(node)
        graph.add_node(attrs.pop("id"), **attrs)
    for edge in payload["edges"]:
        attrs = dict(edge)
        graph.add_edge(attrs.pop("source"), attrs.pop("target"), **attrs)
    return graph


# ------------------------------------------------------------------ area views
_AREA_ID = re.compile(r"^(?:\d{1,10}|\d{1,3}(?:\.\d{1,3}){3})$")


def parse_area_id(text: Any) -> str:
    """Validate an OSPF area ID (``0``, ``1``, ``0.0.0.1``) and return it in dotted form (``0.0.0.0``).

    Raises:
        GraphEngineError: If it is neither a number nor a dotted quad.
    """
    raw = str(text).strip()
    if _AREA_ID.match(raw):
        try:
            return str(ipaddress.IPv4Address(int(raw) if raw.isdigit() else raw))
        except ValueError:
            pass
    raise GraphEngineError(
        f"{text!r} is not an OSPF area ID: use a number (0, 1) or the dotted form (0.0.0.1)"
    )


def _areas_of(attrs: dict[str, Any]) -> set[str]:
    return {area_key(a) for a in attrs.get("areas") or ()}


def _edge_members(attrs: dict[str, Any]) -> list[dict[str, Any]]:
    """Return primary and parallel_links entries normalized with area, link_type, metric, interface_address, and te."""
    primary_area = attrs.get("area")
    primary_type = attrs.get("link_type")
    members: list[dict[str, Any]] = [
        {
            "metric": attrs.get("metric"),
            "area": primary_area,
            "link_type": primary_type,
            "interface_address": attrs.get("interface_address"),
            "te": attrs.get("te"),
        }
    ]
    for parallel in attrs.get("parallel_links") or ():
        members.append(
            {
                "metric": parallel.get("metric"),
                "area": parallel.get("area") or primary_area,
                "link_type": parallel.get("link_type") or primary_type,
                "interface_address": parallel.get("interface_address"),
                "te": parallel.get("te"),
            }
        )
    return members


def _parallel_member_entry(member: dict[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = {"metric": member["metric"]}
    if member.get("link_type") is not None:
        entry["link_type"] = member["link_type"]
    if member.get("area") is not None:
        entry["area"] = member["area"]
    if member.get("interface_address"):
        entry["interface_address"] = member["interface_address"]
    if member.get("te"):
        entry["te"] = member["te"]
    return entry


def filter_graph_by_area(graph: nx.DiGraph, area: str) -> nx.DiGraph:
    """The part of ``graph`` that lives in one OSPF area, for drawing a single area on its own.

    Kept: every router and transit network that belongs to the area - an area border router (ABR) is in the
    area, so it stays, marked with the other areas it borders in ``border_areas`` - and the links of that
    area between them. Links the ABRs have into other areas are left out, which is the point of the view.
    Each kept node lists only this area in ``areas``. The metadata is cut down to match (stale routers,
    one-way links, adjacency issues and flushing LSAs of the area), and ``filtered_area`` records the view.
    The input graph is not modified.

    Raises:
        GraphEngineError: If ``area`` is not an area ID, or no node of the topology is in it.
    """
    wanted = parse_area_id(area)
    members = {n for n, attrs in graph.nodes(data=True) if wanted in _areas_of(attrs)}
    if not members:
        seen = sorted(
            {a for _n, attrs in graph.nodes(data=True) for a in _areas_of(attrs)},
            key=node_sort_key,
        )
        raise GraphEngineError(
            f"Area {wanted} has no routers or networks in this topology (areas seen: {', '.join(seen) or 'none'})"
        )
    view = nx.DiGraph(**dict(graph.graph))
    for node in sorted(members, key=node_sort_key):
        attrs = dict(graph.nodes[node])
        others = sorted(_areas_of(attrs) - {wanted}, key=node_sort_key)
        attrs["areas"] = [wanted]
        if others:
            attrs["border_areas"] = others
        view.add_node(node, **attrs)
    for u, v, attrs in graph.edges(data=True):
        if u not in members or v not in members:
            continue
        all_members = _edge_members(attrs)
        matching = [m for m in all_members if area_key(m.get("area")) == wanted]
        if not matching:
            continue
        if area_key(all_members[0].get("area")) == wanted:
            edge_attrs = dict(attrs)
            rest = [_parallel_member_entry(m) for m in matching[1:]]
            if rest:
                edge_attrs["parallel_links"] = rest
            else:
                edge_attrs.pop("parallel_links", None)
        else:
            ordered = sorted(
                matching,
                key=lambda m: (
                    m["metric"] is None,
                    m["metric"] if m["metric"] is not None else 0,
                ),
            )
            chosen = ordered[0]
            edge_attrs = {
                k: val
                for k, val in attrs.items()
                if k
                not in (
                    "metric",
                    "area",
                    "link_type",
                    "interface_address",
                    "te",
                    "parallel_links",
                )
            }
            edge_attrs["metric"] = chosen["metric"]
            edge_attrs["area"] = chosen["area"]
            edge_attrs["link_type"] = chosen["link_type"]
            if chosen.get("interface_address"):
                edge_attrs["interface_address"] = chosen["interface_address"]
            if chosen.get("te"):
                edge_attrs["te"] = chosen["te"]
            rest = [_parallel_member_entry(m) for m in ordered[1:]]
            if rest:
                edge_attrs["parallel_links"] = rest
        view.add_edge(u, v, **edge_attrs)

    meta = view.graph
    meta["filtered_area"] = wanted
    if "areas" in meta:
        meta["areas"] = [wanted]
    if "stale_nodes" in meta:
        meta["stale_nodes"] = [n for n in meta["stale_nodes"] or () if n in members]
    for key, state in (
        ("one_way_links", "one-way"),
        ("unverified_links", "unverified"),
    ):
        if key in meta:
            meta[key] = len(
                {
                    frozenset((u, v))
                    for u, v, a in view.edges(data=True)
                    if a.get("link_state") == state
                }
            )
    if "adjacency_issues" in meta:
        meta["adjacency_issues"] = [
            i
            for i in meta["adjacency_issues"] or ()
            if i.get("router") in members
            and (not i.get("area") or area_key(i["area"]) == wanted)
            and (
                not i.get("neighbor")
                or i["neighbor"] not in graph
                or i["neighbor"] in members
            )
        ]
    if "flushing_lsas" in meta:
        meta["flushing_lsas"] = [
            e for e in meta["flushing_lsas"] or () if area_key(e.get("area")) == wanted
        ]
    return view


def filter_diff_by_area(
    diff: TopologyDiff, area: str, view: nx.DiGraph
) -> TopologyDiff:
    """The part of a diff that belongs to one area, to go with ``filter_graph_by_area``'s ``view``.

    Added / removed nodes are kept when they were in the area, links and metric changes when the link is
    of that area, findings and routing-table checks when the router they are about is in the view.
    """
    wanted = parse_area_id(area)
    nodes = set(view.nodes)
    return replace(
        diff,
        added_nodes=[r for r in diff.added_nodes if wanted in _areas_of(r)],
        removed_nodes=[r for r in diff.removed_nodes if wanted in _areas_of(r)],
        added_edges=[r for r in diff.added_edges if area_key(r.get("area")) == wanted],
        removed_edges=[
            r for r in diff.removed_edges if area_key(r.get("area")) == wanted
        ],
        changed_metrics=[
            r for r in diff.changed_metrics if area_key(r.get("area")) == wanted
        ],
        changed_node_flags=[
            r
            for r in diff.changed_node_flags
            if r.get("id") in nodes or wanted in _areas_of(r)
        ],
        changed_prefixes=[
            r
            for r in diff.changed_prefixes
            if area_key(r.get("area")) == wanted
            or (not r.get("area") and r.get("router") in nodes)
        ],
        changed_te=[r for r in diff.changed_te if area_key(r.get("area")) == wanted],
        findings=[f for f in diff.findings if f.get("router") in nodes],
        rib_checks=[c for c in diff.rib_checks if c.get("router") in nodes],
    )


@dataclass(frozen=True)
class GuardConfig:
    """Thresholds for the partial-LSDB safety guard (``guard:`` in settings.yaml)."""

    enabled: bool = True
    #: Fraction of previously known nodes that must still be present (0.7 = at most 30% may vanish).
    min_node_retention: float = 0.7
    #: Flag runs where the graph has more disconnected pieces than the baseline.
    flag_partition: bool = True

    @classmethod
    def from_settings(cls, section: dict[str, Any] | None) -> GuardConfig:
        """Build from the ``guard`` mapping of settings.yaml (missing keys use the defaults)."""
        section = section or {}
        if "min_node_retention" not in section and "min_known_ratio" in section:
            logger.warning(
                "guard.min_known_ratio is deprecated; use guard.min_node_retention"
            )
            retention_raw = section.get("min_known_ratio", 0.7)
        else:
            retention_raw = section.get("min_node_retention", 0.7)
        try:
            cfg = cls(
                enabled=bool(section.get("enabled", True)),
                min_node_retention=float(retention_raw),
                flag_partition=bool(section.get("flag_partition", True)),
            )
        except (TypeError, ValueError) as exc:
            raise GraphEngineError(f"Invalid 'guard' settings: {exc}") from exc
        if not 0.0 <= cfg.min_node_retention <= 1.0:
            raise GraphEngineError("guard.min_node_retention must be between 0 and 1")
        return cfg


@dataclass(frozen=True)
class HistoryConfig:
    """Settings of the run history (``history:`` in settings.yaml)."""

    enabled: bool = True
    #: Keep at most this many runs (the oldest are dropped); 0 keeps everything.
    max_runs: int = 2000

    @classmethod
    def from_settings(cls, section: dict[str, Any] | None) -> HistoryConfig:
        """Build from the ``history`` mapping of settings.yaml (missing keys use the defaults)."""
        section = section or {}
        if not isinstance(section, dict):
            raise GraphEngineError("'history' in settings.yaml must be a mapping")
        try:
            cfg = cls(
                enabled=bool(section.get("enabled", True)),
                max_runs=int(section.get("max_runs", 2000)),
            )
        except (TypeError, ValueError) as exc:
            raise GraphEngineError(f"Invalid 'history' settings: {exc}") from exc
        if cfg.max_runs < 0:
            raise GraphEngineError(
                "history.max_runs must not be negative (0 = keep every run)"
            )
        return cfg


#: Run IDs are built from letters, digits and ``_ . -`` only, so they are safe in a URL and in SQL alike.
RUN_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class HistoryStore:
    """Append-only history of the topology: one row per accepted run, in a SQLite file.

    Each row keeps what changed in that run (nodes, links, metrics), whether the run was flagged suspect
    and the cross-check findings, plus the complete graph as the JSON text of ``current_state.json`` -
    so any past state can be loaded again (``get_graph``) and the timeline browsed (``list_runs``).
    Rows are only ever inserted; the single exception is the retention limit ``max_runs``, which drops
    the oldest rows once there are more.

    SQLite makes every insert atomic (a transaction: it is all there or not at all, even if the process dies
    in the middle). Nothing is touched at construction: the directory and the database are created by the
    first ``record``, and reading a store that does not exist yields no runs. Every call uses its own
    connection, so one store can be shared between threads.
    """

    _SCHEMA = """
        CREATE TABLE IF NOT EXISTS runs (
            seq            INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id         TEXT    NOT NULL UNIQUE,
            timestamp      TEXT    NOT NULL,
            node_count     INTEGER NOT NULL,
            link_count     INTEGER NOT NULL,
            added_nodes    TEXT    NOT NULL,
            removed_nodes  TEXT    NOT NULL,
            added_links    TEXT    NOT NULL,
            removed_links  TEXT    NOT NULL,
            metric_changes TEXT    NOT NULL,
            is_suspect     INTEGER NOT NULL,
            findings       TEXT    NOT NULL DEFAULT '[]',
            graph_json     TEXT    NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events (
            seq           INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id      TEXT    NOT NULL UNIQUE,
            run_id        TEXT    NOT NULL,
            timestamp     TEXT    NOT NULL,
            event_type    TEXT    NOT NULL,
            event_name    TEXT    NOT NULL,
            object_status TEXT    NOT NULL,
            severity      TEXT    NOT NULL,
            object_id     TEXT    NOT NULL,
            detected_by   TEXT    NOT NULL,
            area          TEXT    NOT NULL DEFAULT '',
            summary       TEXT    NOT NULL,
            details_json  TEXT    NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_events_run  ON events(run_id);
        CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type, object_status);
        CREATE INDEX IF NOT EXISTS idx_events_obj  ON events(object_id);
        CREATE INDEX IF NOT EXISTS idx_events_det  ON events(detected_by);
        CREATE TABLE IF NOT EXISTS metric_counters (
            name  TEXT    PRIMARY KEY,
            value INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS event_counters (
            event_name    TEXT    NOT NULL,
            object_status TEXT    NOT NULL,
            total         INTEGER NOT NULL,
            PRIMARY KEY (event_name, object_status)
        );
    """
    _SUMMARY_COLUMNS = (
        "run_id, timestamp, node_count, link_count, added_nodes, removed_nodes, "
        "added_links, removed_links, metric_changes, is_suspect, findings"
    )

    def __init__(self, path: str | os.PathLike, max_runs: int = 0) -> None:
        self.path = Path(path)
        self.max_runs = max_runs
        self.last_recorded_events: list[TopologyEvent] = []
        self._init_lock = threading.Lock()
        self._schema_ready = False

    def _initialize_schema(self, conn: sqlite3.Connection) -> None:
        with suppress(sqlite3.OperationalError):
            conn.execute("PRAGMA journal_mode=WAL")
        with suppress(sqlite3.OperationalError):
            conn.execute("PRAGMA synchronous=NORMAL")
        conn.executescript(self._SCHEMA)

    # ------------------------------------------------------------- plumbing
    @contextmanager
    def _connect(self, create: bool = False) -> Iterator[sqlite3.Connection | None]:
        """Open the database (``None`` if it does not exist and ``create`` is False); always closes it."""
        existed = self.path.exists()
        if not create and not existed:
            yield None
            return
        try:
            if create:
                self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.path, timeout=10)
        except (OSError, sqlite3.Error) as exc:
            raise GraphEngineError(
                f"Could not open the history store {self.path}: {exc}"
            ) from exc
        conn.row_factory = sqlite3.Row
        try:
            with suppress(sqlite3.OperationalError):
                conn.execute("PRAGMA busy_timeout = 10000")
            if create:
                with self._init_lock:
                    if not self._schema_ready or not existed:
                        self._initialize_schema(conn)
                        self._schema_ready = True
            yield conn
        finally:
            conn.close()

    @staticmethod
    def new_run_id() -> str:
        """A sortable, unique run ID: the UTC time and a random suffix (``20261027T031500Z-1a2b3c4d``)."""
        return f"{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

    @staticmethod
    def _summary(row: sqlite3.Row) -> dict[str, Any]:
        findings = json.loads(row["findings"])
        counts: dict[str, int] = {}
        for finding in findings:
            sev = str(finding.get("severity"))
            counts[sev] = counts.get(sev, 0) + 1
        return {
            "run_id": row["run_id"],
            "timestamp": row["timestamp"],
            "node_count": row["node_count"],
            "link_count": row["link_count"],
            "added_nodes": json.loads(row["added_nodes"]),
            "removed_nodes": json.loads(row["removed_nodes"]),
            "added_links": json.loads(row["added_links"]),
            "removed_links": json.loads(row["removed_links"]),
            "metric_changes": json.loads(row["metric_changes"]),
            "is_suspect": bool(row["is_suspect"]),
            "finding_counts": counts,
        }

    # --------------------------------------------------------------- writing
    def record(
        self,
        graph: nx.DiGraph,
        diff: TopologyDiff,
        *,
        run_id: str | None = None,
        timestamp: str | None = None,
    ) -> str:
        """Append one run and return its ID.

        ``is_suspect`` is True when the guard flagged the run (it only gets here with ``--accept-changes``).
        Links are written as ``source->target`` (the directed edges of the graph).

        Raises:
            GraphEngineError: If ``run_id`` is not a valid ID, already exists, or the database cannot be written.
        """
        run_id = run_id or self.new_run_id()
        if not RUN_ID.match(run_id):
            raise GraphEngineError(f"Invalid run ID {run_id!r}")
        stamp = timestamp or datetime.now(UTC).isoformat(timespec="seconds")

        def links(records: list[dict]) -> str:
            return json.dumps([f"{r['source']}->{r['target']}" for r in records])

        metric_changes = [
            {
                "source": r["source"],
                "target": r["target"],
                "old_metric": r.get("old_metric"),
                "new_metric": r.get("new_metric"),
            }
            for r in diff.changed_metrics
        ]
        row = (
            run_id,
            stamp,
            graph.number_of_nodes(),
            graph.number_of_edges(),
            json.dumps([r["id"] for r in diff.added_nodes]),
            json.dumps([r["id"] for r in diff.removed_nodes]),
            links(diff.added_edges),
            links(diff.removed_edges),
            json.dumps(metric_changes),
            int(bool(diff.suspect_reasons)),
            json.dumps(diff.findings, default=str),
            json.dumps(graph_to_payload(graph), separators=(",", ":"), default=str),
        )
        self.last_recorded_events = []
        generated_events: list[TopologyEvent] = []
        try:
            with (
                self._connect(create=True) as conn,
                conn,
            ):  # the inner ``with`` is the transaction
                conn.execute("BEGIN IMMEDIATE")
                prev_row = conn.execute(
                    "SELECT findings FROM runs ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_findings = json.loads(prev_row["findings"]) if prev_row else []
                generated_events = diff_to_events(
                    diff, graph, run_id, stamp, prev_findings=prev_findings
                )
                seeded = conn.execute(
                    "SELECT 1 FROM metric_counters WHERE name = 'runs_total'"
                ).fetchone()
                if not seeded:
                    prior_runs = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
                    conn.execute(
                        "INSERT INTO metric_counters (name, value) VALUES ('runs_total', ?)",
                        (int(prior_runs),),
                    )
                    prior_events = conn.execute(
                        "SELECT event_name, object_status, COUNT(*) AS n "
                        "FROM events GROUP BY event_name, object_status"
                    ).fetchall()
                    if prior_events:
                        conn.executemany(
                            "INSERT OR REPLACE INTO event_counters "
                            "(event_name, object_status, total) VALUES (?, ?, ?)",
                            [
                                (r["event_name"], r["object_status"], int(r["n"]))
                                for r in prior_events
                            ],
                        )
                conn.execute(
                    "INSERT INTO runs (run_id, timestamp, node_count, link_count, added_nodes, removed_nodes, "
                    "added_links, removed_links, metric_changes, is_suspect, findings, graph_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    row,
                )
                if generated_events:
                    conn.executemany(
                        "INSERT INTO events (event_id, run_id, timestamp, event_type, event_name, "
                        "object_status, severity, object_id, detected_by, area, summary, details_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        [
                            (
                                ev.event_id,
                                ev.run_id,
                                ev.timestamp,
                                ev.event_type,
                                ev.event_name,
                                ev.object_status,
                                ev.severity,
                                ev.object_id,
                                ev.detected_by,
                                ev.area,
                                ev.summary,
                                json.dumps(ev.details, default=str),
                            )
                            for ev in generated_events
                        ],
                    )
                conn.execute(
                    "UPDATE metric_counters SET value = value + 1 WHERE name = 'runs_total'"
                )
                if generated_events:
                    counts_by_key: dict[tuple[str, str], int] = {}
                    for ev in generated_events:
                        key = (ev.event_name, ev.object_status)
                        counts_by_key[key] = counts_by_key.get(key, 0) + 1
                    conn.executemany(
                        "INSERT INTO event_counters (event_name, object_status, total) "
                        "VALUES (?, ?, ?) "
                        "ON CONFLICT(event_name, object_status) DO UPDATE SET total = total + excluded.total",
                        [(k[0], k[1], v) for k, v in counts_by_key.items()],
                    )
                if self.max_runs > 0:
                    stale = conn.execute(
                        "SELECT seq, run_id FROM runs ORDER BY seq DESC LIMIT -1 OFFSET ?",
                        (self.max_runs,),
                    ).fetchall()
                    if stale:
                        conn.executemany(
                            "DELETE FROM runs WHERE seq = ?",
                            [(r["seq"],) for r in stale],
                        )
                        conn.executemany(
                            "DELETE FROM events WHERE run_id = ?",
                            [(r["run_id"],) for r in stale],
                        )
        except sqlite3.Error as exc:
            raise GraphEngineError(
                f"Could not record run {run_id} in {self.path}: {exc}"
            ) from exc
        self.last_recorded_events = list(generated_events)
        return run_id

    def metric_counters(self) -> tuple[int, dict[tuple[str, str], int]]:
        """Return monotonic ``(runs_total, {(event_name, status): total})`` across retention pruning."""
        rows = self._select(
            "SELECT value FROM metric_counters WHERE name = 'runs_total'"
        )
        if rows:
            runs_total = int(rows[0]["value"])
            event_rows = self._select(
                "SELECT event_name, object_status, total FROM event_counters"
            )
            event_totals = {
                (str(r["event_name"]), str(r["object_status"])): int(r["total"])
                for r in event_rows
            }
            return runs_total, event_totals
        runs_total = self.count()
        event_rows = self._select(
            "SELECT event_name, object_status, COUNT(*) AS n "
            "FROM events GROUP BY event_name, object_status"
        )
        event_totals = {
            (str(r["event_name"]), str(r["object_status"])): int(r["n"])
            for r in event_rows
        }
        return runs_total, event_totals

    # --------------------------------------------------------------- reading
    def _select(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        try:
            with self._connect() as conn:
                return [] if conn is None else conn.execute(sql, params).fetchall()
        except sqlite3.OperationalError as exc:
            if "no such table" in str(
                exc
            ):  # a database file that never got its first run
                return []
            raise GraphEngineError(
                f"Could not read the history store {self.path}: {exc}"
            ) from exc
        except sqlite3.Error as exc:
            raise GraphEngineError(
                f"Could not read the history store {self.path}: {exc}"
            ) from exc

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        """The most recent ``limit`` runs, newest first, without the graph itself (see ``get_run``)."""
        rows = self._select(
            f"SELECT {self._SUMMARY_COLUMNS} FROM runs ORDER BY seq DESC LIMIT ?",
            (max(int(limit), 0),),
        )
        return [self._summary(r) for r in rows]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        """One run with its findings and ``graph_json`` (the state-file text); ``None`` if there is no such run."""
        if not RUN_ID.match(str(run_id)):
            return None
        rows = self._select(
            f"SELECT {self._SUMMARY_COLUMNS}, graph_json FROM runs WHERE run_id = ?",
            (run_id,),
        )
        if not rows:
            return None
        record = self._summary(rows[0])
        record["findings"] = json.loads(rows[0]["findings"])
        record["graph_json"] = rows[0]["graph_json"]
        return record

    def findings(self, run_id: str) -> list[dict[str, Any]]:
        """Just the cross-check findings of one run (cheaper than ``get_run``, which also loads the graph)."""
        if not RUN_ID.match(str(run_id)):
            return []
        rows = self._select("SELECT findings FROM runs WHERE run_id = ?", (run_id,))
        return json.loads(rows[0]["findings"]) if rows else []

    def get_graph(self, run_id: str) -> nx.DiGraph | None:
        """The topology as it was in that run; ``None`` if there is no such run or its state is unreadable."""
        record = self.get_run(run_id)
        if record is None:
            return None
        try:
            return graph_from_payload(json.loads(record["graph_json"]))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            logger.warning("Run %s has an unreadable state (%s)", run_id, exc)
            return None

    def previous_run_id(self, run_id: str) -> str | None:
        """The ID of the run recorded just before ``run_id`` (``None`` for the first run or an unknown ID)."""
        if not RUN_ID.match(str(run_id)):
            return None
        rows = self._select(
            "SELECT run_id FROM runs WHERE seq < (SELECT seq FROM runs WHERE run_id = ?) "
            "ORDER BY seq DESC LIMIT 1",
            (run_id,),
        )
        return rows[0]["run_id"] if rows else None

    def count(self) -> int:
        """How many runs are stored."""
        rows = self._select("SELECT COUNT(*) AS n FROM runs")
        return int(rows[0]["n"]) if rows else 0

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "event_id": row["event_id"],
            "run_id": row["run_id"],
            "timestamp": row["timestamp"],
            "event_type": row["event_type"],
            "event_name": row["event_name"],
            "object_status": row["object_status"],
            "severity": row["severity"],
            "object_id": row["object_id"],
            "detected_by": row["detected_by"],
            "area": row["area"],
            "summary": row["summary"],
            "details": json.loads(row["details_json"]),
        }

    @staticmethod
    def _normalize_iso_utc(ts: str) -> str:
        """Normalize an ISO-8601 timestamp (including ``Z`` or offsets) to UTC ``+00:00``."""
        try:
            dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        except ValueError:
            return ts
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        else:
            dt = dt.astimezone(UTC)
        return dt.isoformat()

    def query_events(
        self,
        *,
        limit: int = 100,
        since: str | None = None,
        until: str | None = None,
        event_type: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        router: str | None = None,
        prefix: str | None = None,
        q: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Filter stored topology events newest-first and return ``(items, total_matching)``."""
        clauses: list[str] = []
        params: list[Any] = []
        if since:
            clauses.append("timestamp >= ?")
            params.append(self._normalize_iso_utc(since))
        if until:
            clauses.append("timestamp <= ?")
            params.append(self._normalize_iso_utc(until))
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if status:
            clauses.append("object_status = ?")
            params.append(status)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if router:
            clauses.append("(detected_by = ? OR object_id = ?)")
            params.extend([router, router])
        if prefix:
            clauses.append("object_id = ?")
            params.append(prefix)
        if q:
            like = f"%{q}%"
            clauses.append("(summary LIKE ? OR object_id LIKE ? OR detected_by LIKE ?)")
            params.extend([like, like, like])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        count_rows = self._select(
            f"SELECT COUNT(*) AS n FROM events {where}", tuple(params)
        )
        total = int(count_rows[0]["n"]) if count_rows else 0
        cap = max(1, min(int(limit), 500))
        rows = self._select(
            f"SELECT event_id, run_id, timestamp, event_type, event_name, object_status, "
            f"severity, object_id, detected_by, area, summary, details_json "
            f"FROM events {where} ORDER BY seq DESC LIMIT ?",
            (*params, cap),
        )
        return [self._row_to_event(r) for r in rows], total

    def event_histogram(
        self,
        *,
        bucket: str = "1h",
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, Any]]:
        """Aggregate event counts into chronological UTC time buckets (``15m``, ``1h``, or ``1d``)."""
        clauses: list[str] = ["strftime('%s', timestamp) IS NOT NULL"]
        params: list[Any] = []
        if since:
            clauses.append("timestamp >= ?")
            params.append(self._normalize_iso_utc(since))
        if until:
            clauses.append("timestamp <= ?")
            params.append(self._normalize_iso_utc(until))
        if bucket == "1d":
            bucket_expr = "strftime('%Y-%m-%dT00:00:00+00:00', timestamp)"
        elif bucket == "15m":
            bucket_expr = (
                "strftime('%Y-%m-%dT%H:', timestamp) || "
                "printf('%02d', (CAST(strftime('%M', timestamp) AS INTEGER) / 15) * 15) || "
                "':00+00:00'"
            )
        else:
            bucket_expr = "strftime('%Y-%m-%dT%H:00:00+00:00', timestamp)"
        where = " AND ".join(clauses)
        rows = self._select(
            f"SELECT "
            f"  {bucket_expr} AS bucket_ts, "
            f"  COUNT(*) AS total, "
            f"  SUM(CASE WHEN object_status IN ('up', 'resolved') THEN 1 ELSE 0 END) AS up_cnt, "
            f"  SUM(CASE WHEN object_status = 'down' THEN 1 ELSE 0 END) AS down_cnt, "
            f"  SUM(CASE WHEN object_status NOT IN ('up', 'resolved', 'down') THEN 1 ELSE 0 END) AS changed_cnt, "
            f"  SUM(CASE WHEN severity = ? THEN 1 ELSE 0 END) AS critical_cnt "
            f"FROM events "
            f"WHERE {where} "
            f"GROUP BY bucket_ts "
            f"ORDER BY bucket_ts ASC",
            (CRITICAL, *params),
        )
        return [
            {
                "ts": str(row["bucket_ts"]),
                "total": int(row["total"]),
                "up": int(row["up_cnt"]),
                "down": int(row["down_cnt"]),
                "changed": int(row["changed_cnt"]),
                "critical": int(row["critical_cnt"]),
            }
            for row in rows
            if row["bucket_ts"] is not None
        ]


@dataclass
class TopologyDiff:
    """Difference between the previous and the current topology.

    Every entry is a plain dict (JSON-friendly) carrying the node/edge attributes,
    so downstream consumers - e.g. the visualizer, which must still draw removed
    elements - need nothing but this report.
    """

    baseline_available: bool = False
    added_nodes: list[dict] = field(default_factory=list)
    removed_nodes: list[dict] = field(default_factory=list)
    added_edges: list[dict] = field(default_factory=list)
    removed_edges: list[dict] = field(default_factory=list)
    changed_metrics: list[dict] = field(default_factory=list)
    changed_node_flags: list[dict] = field(default_factory=list)
    changed_prefixes: list[dict] = field(default_factory=list)
    changed_te: list[dict] = field(default_factory=list)
    #: Why the run looks like a partial LSDB (empty = trustworthy).
    suspect_reasons: list[str] = field(default_factory=list)
    #: False when the guard kept the previous baseline instead of saving this run.
    baseline_updated: bool = True
    #: Cross-check results (``correlation.Finding.to_dict()``): LSDB vs neighbour state, neighbour flaps,
    #: SPF vs routing table. Empty when no neighbour/routing data was collected - except the area coverage
    #: findings (``AREA_UNPOLLED``), which need nothing but the topology.
    findings: list[dict] = field(default_factory=list)
    #: Per polled router: how many routing-table entries were seen, checked and found consistent.
    rib_checks: list[dict] = field(default_factory=list)
    #: Which OSPF areas the seeds covered and which nobody read (``correlation.AreaCoverage.to_dict()``);
    #: ``None`` only when the diff was not produced by ``GraphEngine.process``.
    area_coverage: dict[str, Any] | None = None

    @property
    def has_changes(self) -> bool:
        return any(
            (
                self.added_nodes,
                self.removed_nodes,
                self.added_edges,
                self.removed_edges,
                self.changed_metrics,
                self.changed_node_flags,
                self.changed_prefixes,
                self.changed_te,
            )
        )

    @property
    def critical_findings(self) -> list[dict]:
        return [f for f in self.findings if f.get("severity") == CRITICAL]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class GraphEngine:
    """Builds, compares and persists the OSPF topology graph."""

    #: Default data directory — resolved from this file so it works regardless of CWD.
    _DEFAULT_DATA_DIR: Path = Path(__file__).resolve().parent.parent / "data"

    def __init__(
        self,
        data_dir: str | os.PathLike | None = None,
        guard: GuardConfig | None = None,
        history: HistoryConfig | None = None,
        *,
        changelog_max_bytes: int = DEFAULT_JSONL_MAX_BYTES,
        changelog_backup_count: int = DEFAULT_JSONL_BACKUPS,
    ) -> None:
        self.data_dir = (
            Path(data_dir) if data_dir is not None else self._DEFAULT_DATA_DIR
        )
        self.guard = guard or GuardConfig()
        self.current_path = self.data_dir / "current_state.json"
        self.previous_path = self.data_dir / "previous_state.json"
        self.suspect_path = self.data_dir / "suspect_state.json"
        self.changelog_path = self.data_dir / "changelog.jsonl"
        self._changelog_max_bytes = max(0, int(changelog_max_bytes))
        self._changelog_backup_count = max(0, int(changelog_backup_count))
        history = history or HistoryConfig()
        #: Every accepted run is appended here (``data/history/history.db``); ``None`` when switched off.
        self.history: HistoryStore | None = (
            HistoryStore(self.data_dir / "history" / "history.db", history.max_runs)
            if history.enabled
            else None
        )
        #: ID of the run ``process`` last recorded in the history (``None`` if it recorded none).
        self.last_run_id: str | None = None
        #: Normalized ``TopologyEvent`` list emitted by the latest accepted ``process`` run.
        self.last_events: list[TopologyEvent] = []

    # ------------------------------------------------------------------- build
    def build_graph(self, parsed: dict[str, Any]) -> nx.DiGraph:
        """Create a directed graph from the parser's standardized dictionary.

        Raises:
            GraphEngineError: If the dictionary is malformed or contains no nodes.
        """
        try:
            graph = nx.DiGraph(**dict(parsed.get("metadata") or {}))
            for node in parsed["nodes"]:
                attrs = dict(node)
                graph.add_node(attrs.pop("id"), **attrs)
            for edge in parsed["edges"]:
                attrs = dict(edge)
                graph.add_edge(attrs.pop("source"), attrs.pop("target"), **attrs)
        except (KeyError, TypeError, AttributeError) as exc:
            raise GraphEngineError(
                f"Parsed topology has an unexpected shape: {exc!r}"
            ) from exc

        if graph.number_of_nodes() == 0:
            raise GraphEngineError(
                "Parsed topology contains no nodes; refusing to use it as a baseline"
            )
        if not nx.is_weakly_connected(graph):
            logger.warning(
                "Topology is split into %d disconnected pieces - the LSDB may be partial "
                "(adjacency down on the seed router, or multiple areas)",
                nx.number_weakly_connected_components(graph),
            )
        return graph

    # ------------------------------------------------------------- persistence
    def load_graph(self, path: str | os.PathLike) -> nx.DiGraph | None:
        """Load a saved state file; return ``None`` if it is missing or unusable."""
        path = Path(path)
        if not path.exists():
            return None
        try:
            return graph_from_payload(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            logger.warning(
                "Ignoring unreadable state file %s (%s); treating this run as a fresh baseline",
                path,
                exc,
            )
            return None

    def save_graph(
        self, graph: nx.DiGraph, path: str | os.PathLike | None = None
    ) -> Path:
        """Write the graph as JSON (nodes + edges + metadata) atomically."""
        path = Path(path) if path else self.current_path
        graph.graph["generated_at"] = datetime.now(UTC).isoformat(timespec="seconds")
        try:
            atomic_write_text(
                path, json.dumps(graph_to_payload(graph), indent=2) + "\n"
            )  # atomic: readers never see a half-written file
        except OSError as exc:
            raise GraphEngineError(f"Could not write state file {path}: {exc}") from exc
        logger.info("Saved topology state to %s", path)
        return path

    def rotate_state(self) -> bool:
        """Atomically copy a valid current_state.json to previous_state.json without removing current."""
        if not self.current_path.exists():
            return False
        try:
            raw = self.current_path.read_text(encoding="utf-8")
            graph_from_payload(json.loads(raw))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            logger.warning(
                "Skipping state rotation because %s is unreadable or invalid (%s)",
                self.current_path,
                exc,
            )
            return False
        try:
            atomic_write_text(self.previous_path, raw)
        except OSError as exc:
            raise GraphEngineError(
                f"Could not copy {self.current_path} to {self.previous_path}: {exc}"
            ) from exc
        return True

    # ------------------------------------------------------------------- compare
    @staticmethod
    def _node_record(graph: nx.DiGraph, node: str) -> dict[str, Any]:
        attrs = dict(graph.nodes[node])
        return {"id": node, "label": display_name(node, attrs), **attrs}

    @staticmethod
    def _edge_record(graph: nx.DiGraph, source: str, target: str) -> dict[str, Any]:
        return {
            "source": source,
            "target": target,
            "source_label": display_name(source, graph.nodes[source]),
            "target_label": display_name(target, graph.nodes[target]),
            **graph.edges[source, target],
        }

    def compare(self, old: nx.DiGraph | None, new: nx.DiGraph) -> TopologyDiff:
        """Diff two graphs. With no baseline, nothing is reported as changed."""
        if old is None:
            return TopologyDiff(baseline_available=False)

        def by_node(ids) -> list:
            return sorted(ids, key=node_sort_key)

        def by_edge(pairs) -> list:
            return sorted(
                pairs, key=lambda e: (node_sort_key(e[0]), node_sort_key(e[1]))
            )

        old_nodes, new_nodes = set(old.nodes), set(new.nodes)
        old_edges, new_edges = set(old.edges), set(new.edges)

        diff = TopologyDiff(baseline_available=True)
        diff.added_nodes = [
            self._node_record(new, n) for n in by_node(new_nodes - old_nodes)
        ]
        diff.removed_nodes = [
            self._node_record(old, n) for n in by_node(old_nodes - new_nodes)
        ]
        diff.added_edges = [
            self._edge_record(new, u, v) for u, v in by_edge(new_edges - old_edges)
        ]
        diff.removed_edges = [
            self._edge_record(old, u, v) for u, v in by_edge(old_edges - new_edges)
        ]
        for u, v in by_edge(old_edges & new_edges):
            old_attrs = old.edges[u, v]
            new_attrs = new.edges[u, v]
            if not old_attrs.get("parallel_links") and not new_attrs.get(
                "parallel_links"
            ):
                old_metric, new_metric = (
                    old_attrs.get("metric"),
                    new_attrs.get("metric"),
                )
                if old_metric != new_metric:
                    record = self._edge_record(new, u, v)
                    record.update(old_metric=old_metric, new_metric=new_metric)
                    record.pop("metric", None)
                    diff.changed_metrics.append(record)
                continue
            old_map = {
                (area_key(m.get("area")), str(m.get("interface_address") or "")): m
                for m in _edge_members(old_attrs)
            }
            new_map = {
                (area_key(m.get("area")), str(m.get("interface_address") or "")): m
                for m in _edge_members(new_attrs)
            }
            for key in sorted(new_map.keys() - old_map.keys()):
                m = new_map[key]
                rec = {
                    "source": u,
                    "target": v,
                    "source_label": display_name(u, new.nodes[u]),
                    "target_label": display_name(v, new.nodes[v]),
                    "metric": m["metric"],
                    "area": m["area"],
                    "link_type": m["link_type"],
                    "parallel": True,
                }
                if m.get("interface_address"):
                    rec["interface_address"] = m["interface_address"]
                diff.added_edges.append(rec)
            for key in sorted(old_map.keys() - new_map.keys()):
                m = old_map[key]
                rec = {
                    "source": u,
                    "target": v,
                    "source_label": display_name(u, old.nodes[u]),
                    "target_label": display_name(v, old.nodes[v]),
                    "metric": m["metric"],
                    "area": m["area"],
                    "link_type": m["link_type"],
                    "parallel": True,
                }
                if m.get("interface_address"):
                    rec["interface_address"] = m["interface_address"]
                diff.removed_edges.append(rec)
            for key in sorted(old_map.keys() & new_map.keys()):
                old_m, new_m = old_map[key], new_map[key]
                if old_m.get("metric") != new_m.get("metric"):
                    rec = {
                        "source": u,
                        "target": v,
                        "source_label": display_name(u, new.nodes[u]),
                        "target_label": display_name(v, new.nodes[v]),
                        "old_metric": old_m.get("metric"),
                        "new_metric": new_m.get("metric"),
                        "area": new_m.get("area"),
                        "link_type": new_m.get("link_type"),
                    }
                    if new_m.get("interface_address"):
                        rec["interface_address"] = new_m["interface_address"]
                    diff.changed_metrics.append(rec)
        diff.changed_node_flags = self._diff_node_flags(old, new)
        diff.changed_prefixes = self._diff_prefixes(old, new)
        diff.changed_te = self._diff_te(old, new)
        return diff

    @staticmethod
    def _diff_te(old: nx.DiGraph, new: nx.DiGraph) -> list[dict]:
        """Detect changes to Type 10 Opaque Area TE & SRLG attributes on surviving edges."""
        changes_out: list[dict] = []
        fields = (
            "te_metric",
            "max_bw_bps",
            "max_reservable_bw_bps",
            "unreserved_bw_bps",
            "admin_groups",
            "srlgs",
        )
        common = sorted(
            set(old.edges) & set(new.edges),
            key=lambda e: (node_sort_key(e[0]), node_sort_key(e[1])),
        )
        for u, v in common:
            old_attrs, new_attrs = old.edges[u, v], new.edges[u, v]
            if not old_attrs.get("parallel_links") and not new_attrs.get(
                "parallel_links"
            ):
                pairs = [
                    (
                        old_attrs.get("te"),
                        new_attrs.get("te"),
                        str(new_attrs.get("area") or ""),
                    )
                ]
            else:
                old_map = {
                    (
                        area_key(m.get("area")),
                        str(
                            m.get("interface_address")
                            or (m.get("te") or {}).get("local_ip")
                            or ""
                        ),
                    ): m
                    for m in _edge_members(old_attrs)
                }
                new_map = {
                    (
                        area_key(m.get("area")),
                        str(
                            m.get("interface_address")
                            or (m.get("te") or {}).get("local_ip")
                            or ""
                        ),
                    ): m
                    for m in _edge_members(new_attrs)
                }
                pairs = [
                    (
                        (old_map.get(k) or {}).get("te"),
                        (new_map.get(k) or {}).get("te"),
                        k[0],
                    )
                    for k in sorted(old_map.keys() | new_map.keys())
                ]
            for old_te, new_te, area in pairs:
                if (old_te or None) == (new_te or None):
                    continue
                field_diffs: dict[str, dict[str, Any]] = {}
                for key in fields:
                    ov = (old_te or {}).get(key)
                    nv = (new_te or {}).get(key)
                    if ov != nv:
                        field_diffs[key] = {"old": ov, "new": nv}
                if field_diffs:
                    ref = new_te or old_te or {}
                    changes_out.append(
                        {
                            "source": u,
                            "target": v,
                            "area": area,
                            "local_ip": ref.get("local_ip"),
                            "remote_ip": ref.get("remote_ip"),
                            "changes": field_diffs,
                        }
                    )
        return changes_out

    @staticmethod
    def _diff_node_flags(old: nx.DiGraph, new: nx.DiGraph) -> list[dict]:
        """Detect changes to abr/asbr/max_metric flags on surviving router nodes."""
        changes: list[dict] = []
        common = sorted(set(old.nodes) & set(new.nodes), key=node_sort_key)
        for nid in common:
            old_d, new_d = old.nodes[nid], new.nodes[nid]
            if old_d.get("type") == "network" or new_d.get("type") == "network":
                continue
            areas = [str(a) for a in (new_d.get("areas") or ())]
            for attr, old_val, new_val in (
                ("abr", bool(old_d.get("abr")), bool(new_d.get("abr"))),
                (
                    "asbr",
                    bool(old_d.get("asbr") or old_d.get("is_asbr")),
                    bool(new_d.get("asbr") or new_d.get("is_asbr")),
                ),
                (
                    "max_metric",
                    bool(old_d.get("max_metric")),
                    bool(new_d.get("max_metric")),
                ),
            ):
                if old_val != new_val:
                    changes.append(
                        {
                            "id": nid,
                            "label": display_name(nid, new_d),
                            "attribute": attr,
                            "old": old_val,
                            "new": new_val,
                            "areas": areas,
                        }
                    )
        return changes

    @staticmethod
    def _extract_prefixes(graph: nx.DiGraph) -> dict[tuple[str, str, str, str], dict]:
        """Collect normalized (router, area, kind, prefix) records across stub, transit, external, and NSSA."""
        records: dict[tuple[str, str, str, str], dict] = {}
        for nid, d in graph.nodes(data=True):
            if d.get("type") == "network":
                prefix = d.get("prefix")
                if prefix:
                    area = str(
                        d.get("area") or next(iter(d.get("areas") or ()), "") or ""
                    )
                    router = str(d.get("dr") or nid)
                    records[(router, area, "transit", str(prefix))] = {
                        "prefix": str(prefix),
                        "router": router,
                        "kind": "transit",
                        "subtype": None,
                        "area": area,
                        "metric": 0,
                    }
                continue
            default_area = str(next(iter(d.get("areas") or ()), "") or "")
            for p in d.get("prefixes") or ():
                if not p.get("prefix"):
                    continue
                area = str(p.get("area") or default_area)
                prefix = str(p["prefix"])
                records[(nid, area, "stub", prefix)] = {
                    "prefix": prefix,
                    "router": nid,
                    "kind": "stub",
                    "subtype": None,
                    "area": area,
                    "metric": p.get("metric"),
                }
            for ext in d.get("externals") or ():
                if not ext.get("prefix"):
                    continue
                mtype = ext.get("metric_type")
                kind = "nssa" if mtype in ("N1", "N2") else "external"
                area = str(ext.get("area") or "")
                prefix = str(ext["prefix"])
                records[(nid, area, kind, prefix)] = {
                    "prefix": prefix,
                    "router": nid,
                    "kind": kind,
                    "subtype": mtype,
                    "area": area,
                    "metric": ext.get("metric"),
                }
        return records

    @classmethod
    def _diff_prefixes(cls, old: nx.DiGraph, new: nx.DiGraph) -> list[dict]:
        """Compute added, removed, and metric/subtype-changed prefixes between baselines."""
        old_map = cls._extract_prefixes(old)
        new_map = cls._extract_prefixes(new)
        changes: list[dict] = []

        def _sort_key(k: tuple[str, str, str, str]) -> tuple:
            return (node_sort_key(k[0]), k[1], k[2], k[3])

        for key in sorted(new_map.keys() - old_map.keys(), key=_sort_key):
            rec = new_map[key]
            changes.append(
                {
                    "action": "added",
                    "prefix": rec["prefix"],
                    "router": rec["router"],
                    "kind": rec["kind"],
                    "subtype": rec["subtype"],
                    "area": rec["area"],
                    "old_metric": None,
                    "new_metric": rec["metric"],
                }
            )
        for key in sorted(old_map.keys() - new_map.keys(), key=_sort_key):
            rec = old_map[key]
            changes.append(
                {
                    "action": "removed",
                    "prefix": rec["prefix"],
                    "router": rec["router"],
                    "kind": rec["kind"],
                    "subtype": rec["subtype"],
                    "area": rec["area"],
                    "old_metric": rec["metric"],
                    "new_metric": None,
                }
            )
        for key in sorted(old_map.keys() & new_map.keys(), key=_sort_key):
            o_rec, n_rec = old_map[key], new_map[key]
            if (
                o_rec["metric"] != n_rec["metric"]
                or o_rec["subtype"] != n_rec["subtype"]
            ):
                changes.append(
                    {
                        "action": "changed",
                        "prefix": n_rec["prefix"],
                        "router": n_rec["router"],
                        "kind": n_rec["kind"],
                        "subtype": n_rec["subtype"],
                        "area": n_rec["area"],
                        "old_metric": o_rec["metric"],
                        "new_metric": n_rec["metric"],
                    }
                )
        return changes

    # ---------------------------------------------------------------- area view
    @staticmethod
    def filter_by_area(graph: nx.DiGraph, area: str) -> nx.DiGraph:
        """One OSPF area of ``graph`` on its own (see ``filter_graph_by_area``). Presentation only: the
        baseline and the history always hold the whole topology."""
        return filter_graph_by_area(graph, area)

    @staticmethod
    def filter_diff_by_area(
        diff: TopologyDiff, area: str, view: nx.DiGraph
    ) -> TopologyDiff:
        """The part of ``diff`` that belongs to the area view ``view`` (see ``filter_diff_by_area``)."""
        return filter_diff_by_area(diff, area, view)

    # --------------------------------------------------------------------- guard
    @staticmethod
    def _described(graph: nx.DiGraph) -> set[str]:
        """Nodes that have an LSA of their own in the database (not just a reference to them)."""
        return {n for n, attrs in graph.nodes(data=True) if attrs.get("resolved", True)}

    def assess(
        self,
        old: nx.DiGraph | None,
        new: nx.DiGraph,
        partial_sources: Sequence[str] = (),
    ) -> list[str]:
        """Return reasons why ``new`` looks like a partial LSDB (empty list = looks fine).

        ``partial_sources`` names seed routers that should have contributed but could not be polled
        (multi-seed merge). Their part of the network is simply absent, which the retention check below
        cannot always tell from a real outage (losing 3 of 16 routers stays above the threshold), so
        any such seed makes the run suspect. It follows the guard's switch and, like every other
        check, needs a baseline to compare with.

        Retention counts only nodes that still have their *own* LSA. In a partial LSDB the
        surviving LSAs keep referring to the missing routers, so those routers stay in the
        graph as placeholders; counting them would hide exactly the failure being detected.
        """
        guard = self.guard
        if not guard.enabled or old is None:
            return []
        reasons = []
        if partial_sources:
            reasons.append(
                f"{len(partial_sources)} seed router(s) could not be polled ({', '.join(partial_sources)}); "
                "the merged view may be missing part of the network"
            )
        known = self._described(old)
        if known:
            kept = len(known & self._described(new))
            retention = kept / len(known)
            if retention < guard.min_node_retention:
                reasons.append(
                    f"only {kept} of {len(known)} previously known nodes still have an LSA in the database "
                    f"({retention:.0%}, minimum {guard.min_node_retention:.0%})"
                )
        if guard.flag_partition:
            before = nx.number_weakly_connected_components(old)
            after = nx.number_weakly_connected_components(new)
            if after > before:
                reasons.append(
                    f"the topology split into {after} disconnected parts (was {before})"
                )
        return reasons

    # ------------------------------------------------------------------ pipeline
    def process(
        self,
        parsed: dict[str, Any],
        accept_changes: bool = False,
        dry_run: bool = False,
        partial_sources: Sequence[str] = (),
        details: Sequence[SourceDetail] = (),
        seeds: Sequence[Any] = (),
    ) -> tuple[nx.DiGraph, TopologyDiff]:
        """Build the graph, diff it against the baseline and (if trustworthy) save it.

        Args:
            parsed: The parser's standardized dictionary.
            accept_changes: Commit this run as the new baseline even if the guard flagged it.
            dry_run: Build and diff without writing any state files.
            partial_sources: Seed routers that failed to answer; see ``assess``.
            details: What each polled router reported besides the LSDB (neighbour table, routing table);
                cross-checked against the topology into ``diff.findings`` (see ``correlation``).
            seeds: ``poller.SeedResult``-like objects (``host``, ``status``, ``tags``); optional, lets the
                area coverage audit name the seed behind each area (see ``correlation.audit_area_coverage``).

        Returns:
            ``(graph, diff)``. ``diff.suspect_reasons`` / ``diff.baseline_updated`` tell
            whether the guard held the baseline back.
        """
        graph = self.build_graph(parsed)
        baseline = self.load_graph(self.current_path)
        if baseline is None:
            baseline = self.load_graph(
                self.previous_path
            )  # crash recovery / first run after rotation
        diff = self.compare(baseline, graph)
        diff.suspect_reasons = self.assess(baseline, graph, partial_sources)
        report = correlate(graph, details, baseline, seeds)
        diff.findings = [f.to_dict() for f in report.findings]
        diff.rib_checks = report.rib_checks
        if report.area_coverage is not None:
            diff.area_coverage = report.area_coverage.to_dict()

        self.last_events = []
        if dry_run:
            diff.baseline_updated = False
            logger.info("Dry run — topology built and diffed; no state files written")
            return graph, diff

        if diff.suspect_reasons and not accept_changes:
            diff.baseline_updated = False
            self.save_graph(graph, self.suspect_path)
            logger.warning(
                "Run looks like a partial LSDB; baseline kept. Observed state saved to %s",
                self.suspect_path,
            )
            self._append_changelog(diff, graph)
            return graph, diff

        prev_findings = (
            self.history.findings(self.last_run_id)
            if (self.history is not None and self.last_run_id)
            else []
        )
        if self.rotate_state():
            logger.debug("Rotated %s -> %s", self.current_path, self.previous_path)
        self.save_graph(graph)
        self.suspect_path.unlink(
            missing_ok=True
        )  # any earlier suspect snapshot is now stale
        self._append_changelog(diff, graph)
        self._record_history(graph, diff)
        if self.last_run_id and self.history is not None:
            self.last_events = list(self.history.last_recorded_events)
        else:
            self.last_events = diff_to_events(
                diff,
                graph,
                run_id="ephemeral",
                timestamp=datetime.now(UTC).isoformat(timespec="seconds"),
                prev_findings=prev_findings,
            )
        return graph, diff

    def _record_history(self, graph: nx.DiGraph, diff: TopologyDiff) -> None:
        """Append the accepted run to the history store (never raises: the baseline is already saved)."""
        self.last_run_id = None
        if self.history is None:
            return
        try:
            self.last_run_id = self.history.record(graph, diff)
        except GraphEngineError as exc:
            logger.warning("Run not added to the history: %s", exc)
            return
        logger.info("Recorded run %s in %s", self.last_run_id, self.history.path)

    def _append_changelog(self, diff: TopologyDiff, graph: nx.DiGraph) -> None:
        """Append a one-line JSON entry to ``data/changelog.jsonl`` (never raises)."""
        entry = {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "status": "suspect"
            if (diff.suspect_reasons and not diff.baseline_updated)
            else "ok",
            "nodes": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            "added_nodes": len(diff.added_nodes),
            "removed_nodes": len(diff.removed_nodes),
            "added_edges": len(diff.added_edges),
            "removed_edges": len(diff.removed_edges),
            "changed_metrics": len(diff.changed_metrics),
            "changed_node_flags": len(diff.changed_node_flags),
            "changed_prefixes": len(diff.changed_prefixes),
            "changed_te": len(diff.changed_te),
        }
        for key, count in (
            ("stale_nodes", len(graph.graph.get("stale_nodes") or [])),
            ("one_way_links", graph.graph.get("one_way_links") or 0),
            ("adjacency_issues", len(graph.graph.get("adjacency_issues") or [])),
        ):
            if key in graph.graph:
                entry[key] = count
        if diff.findings:
            entry["findings"] = {
                sev: sum(1 for f in diff.findings if f["severity"] == sev)
                for sev in ("critical", "warning", "info")
                if any(f["severity"] == sev for f in diff.findings)
            }
        sources = graph.graph.get("sources")
        if sources:
            entry["sources_ok"] = [
                s["name"] for s in sources if s.get("status") == "ok"
            ]
        try:
            append_jsonl_locked(
                self.changelog_path,
                [json.dumps(entry)],
                max_bytes=self._changelog_max_bytes,
                backup_count=self._changelog_backup_count,
            )
        except OSError as exc:
            logger.warning(
                "Could not write to changelog %s: %s", self.changelog_path, exc
            )
