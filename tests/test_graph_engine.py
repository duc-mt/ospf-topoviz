"""
==============================================================================
Module Name:   test_graph_engine.py
Description:   Source module test_graph_engine.py.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-10
Version:       1.0.0
License:       MIT
==============================================================================
Usage:         python3 test_graph_engine.py [options]
Notes:         Requires Python 3.8+
==============================================================================
"""

from __future__ import annotations

import json
from copy import deepcopy

import pytest

from src.graph_engine import GraphEngine, GuardConfig


def topology(extra_routers: int = 0) -> dict:
    """A ring of routers r1..rN plus one transit network; every node stays connected."""
    ids = [f"10.0.0.{i}" for i in range(1, 6 + extra_routers)]
    nodes = [
        {"id": r, "type": "router", "areas": ["0.0.0.0"], "resolved": True} for r in ids
    ]
    edges = []
    for a, b in zip(ids, ids[1:] + ids[:1]):
        edges.append(
            {
                "source": a,
                "target": b,
                "metric": 10,
                "link_type": "point-to-point",
                "area": "0.0.0.0",
            }
        )
        edges.append(
            {
                "source": b,
                "target": a,
                "metric": 10,
                "link_type": "point-to-point",
                "area": "0.0.0.0",
            }
        )
    return {"metadata": {}, "nodes": nodes, "edges": edges}


def without(parsed: dict, drop: set[str]) -> dict:
    out = deepcopy(parsed)
    out["nodes"] = [n for n in out["nodes"] if n["id"] not in drop]
    out["edges"] = [
        e for e in out["edges"] if e["source"] not in drop and e["target"] not in drop
    ]
    return out


def read(path):
    return json.loads(path.read_text())


def test_first_run_saves_baseline_without_changes(tmp_path):
    engine = GraphEngine(tmp_path)
    _, diff = engine.process(topology())
    assert (
        not diff.baseline_available and not diff.has_changes and diff.baseline_updated
    )
    assert engine.current_path.exists() and not engine.previous_path.exists()


def test_unchanged_second_run_rotates_state(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    _, diff = engine.process(topology())
    assert diff.baseline_available and not diff.has_changes
    assert engine.previous_path.exists() and engine.current_path.exists()


def test_metric_change_and_link_removal_are_reported(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    changed = topology()
    changed["edges"][0]["metric"] = 99
    del changed["edges"][3]
    _, diff = engine.process(changed)
    assert [(e["old_metric"], e["new_metric"]) for e in diff.changed_metrics] == [
        (10, 99)
    ]
    assert len(diff.removed_edges) == 1 and not diff.suspect_reasons


def test_guard_holds_baseline_when_too_many_nodes_vanish(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    before = read(engine.current_path)

    degraded = without(
        topology(), {"10.0.0.3", "10.0.0.4", "10.0.0.5"}
    )  # 2 of 5 kept = 40%
    _, diff = engine.process(degraded)

    assert diff.suspect_reasons and not diff.baseline_updated
    assert read(engine.current_path)["nodes"] == before["nodes"]  # baseline untouched
    assert not engine.previous_path.exists()  # and not rotated
    assert engine.suspect_path.exists()
    assert len(diff.removed_nodes) == 3  # the report still shows what was seen


def test_guard_counts_only_nodes_that_still_have_an_lsa(tmp_path):
    """Surviving LSAs keep referencing vanished routers, which then linger as unresolved placeholders."""
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    partial = topology()
    for node in partial["nodes"]:
        if node["id"] in {"10.0.0.3", "10.0.0.4", "10.0.0.5"}:
            node["resolved"] = (
                False  # still referenced by neighbors, but no LSA of their own
            )
    _, diff = engine.process(partial)
    assert diff.suspect_reasons and not diff.baseline_updated
    assert "still have an LSA" in diff.suspect_reasons[0]


def test_guard_flags_partition_even_with_high_retention(tmp_path):
    engine = GraphEngine(tmp_path, GuardConfig(min_node_retention=0.0))
    engine.process(topology(extra_routers=4))  # 10-router ring
    split = topology(extra_routers=4)
    # Cut the ring in two places -> two weakly connected parts, all nodes still present.
    cut = {
        ("10.0.0.2", "10.0.0.3"),
        ("10.0.0.3", "10.0.0.2"),
        ("10.0.0.7", "10.0.0.8"),
        ("10.0.0.8", "10.0.0.7"),
    }
    split["edges"] = [
        e for e in split["edges"] if (e["source"], e["target"]) not in cut
    ]
    _, diff = engine.process(split)
    assert (
        any("disconnected" in r for r in diff.suspect_reasons)
        and not diff.baseline_updated
    )


def test_accept_changes_commits_a_flagged_run(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    degraded = without(topology(), {"10.0.0.3", "10.0.0.4", "10.0.0.5"})
    engine.process(degraded)  # held back
    _, diff = engine.process(degraded, accept_changes=True)
    assert diff.suspect_reasons and diff.baseline_updated
    assert len(read(engine.current_path)["nodes"]) == 2
    assert engine.previous_path.exists() and not engine.suspect_path.exists()


def test_guard_can_be_disabled(tmp_path):
    engine = GraphEngine(tmp_path, GuardConfig(enabled=False))
    engine.process(topology())
    _, diff = engine.process(without(topology(), {"10.0.0.3", "10.0.0.4", "10.0.0.5"}))
    assert not diff.suspect_reasons and diff.baseline_updated


def test_recovers_from_crash_between_rotation_and_write(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    engine.rotate_state()
    engine.current_path.unlink()  # simulate missing current while previous holds the baseline
    assert not engine.current_path.exists()
    _, diff = engine.process(topology())
    assert diff.baseline_available and not diff.has_changes


def test_corrupt_state_is_treated_as_no_baseline(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    engine.current_path.write_text("{not json")
    _, diff = engine.process(topology())
    assert not diff.baseline_available


def test_empty_topology_is_rejected(tmp_path):
    from src.graph_engine import GraphEngineError

    with pytest.raises(GraphEngineError):
        GraphEngine(tmp_path).process({"metadata": {}, "nodes": [], "edges": []})


def test_guard_settings_validation():
    from src.graph_engine import GraphEngineError

    assert GuardConfig.from_settings(None) == GuardConfig()
    assert (
        GuardConfig.from_settings({"min_node_retention": 0.5}).min_node_retention == 0.5
    )
    with pytest.raises(GraphEngineError):
        GuardConfig.from_settings({"min_node_retention": 3})


def test_interface_address_survives_state_round_trip_and_reaches_removed_edge_records(
    tmp_path,
):
    """The diagram labels removed links too, so the diff must carry each edge's interface address."""
    engine = GraphEngine(tmp_path)
    with_addr = topology()
    for edge in with_addr["edges"]:
        edge["interface_address"] = "10.9.9." + edge["source"].split(".")[-1]
    engine.process(with_addr)
    assert (
        engine.load_graph(engine.current_path).edges["10.0.0.1", "10.0.0.2"][
            "interface_address"
        ]
        == "10.9.9.1"
    )

    shrunk = deepcopy(with_addr)
    shrunk["edges"] = [
        e
        for e in shrunk["edges"]
        if {e["source"], e["target"]} != {"10.0.0.1", "10.0.0.2"}
    ]
    _, diff = engine.process(shrunk)
    assert {e["interface_address"] for e in diff.removed_edges} == {
        "10.9.9.1",
        "10.9.9.2",
    }


# ------------------------------------------- unreachable seeds (multi-seed merge)
def test_unreachable_seed_makes_the_run_suspect_even_when_every_node_is_still_there(
    tmp_path,
):
    """Retention alone cannot see a missing seed whose area is small, so the guard is told about it."""
    engine = GraphEngine(tmp_path)
    engine.process(topology(extra_routers=1))
    before = read(engine.current_path)
    graph, diff = engine.process(
        topology(extra_routers=1), partial_sources=["10.255.255.10"]
    )
    assert not diff.baseline_updated
    assert any("10.255.255.10" in reason for reason in diff.suspect_reasons)
    assert (
        read(engine.current_path) == before
    )  # atomic rotation untouched: baseline kept as it was
    assert engine.suspect_path.exists()


def test_unreachable_seed_can_be_overridden_with_accept_changes(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    _graph, diff = engine.process(
        topology(), partial_sources=["h"], accept_changes=True
    )
    assert diff.baseline_updated and diff.suspect_reasons


def test_unreachable_seed_is_ignored_on_the_first_run_and_when_the_guard_is_off(
    tmp_path,
):
    first = GraphEngine(tmp_path / "first")
    _graph, diff = first.process(topology(), partial_sources=["h"])
    assert diff.baseline_updated and not diff.suspect_reasons

    off = GraphEngine(tmp_path / "off", guard=GuardConfig(enabled=False))
    off.process(topology())
    _graph, diff = off.process(topology(), partial_sources=["h"])
    assert diff.baseline_updated and not diff.suspect_reasons


def test_unreachable_seed_does_not_change_a_normal_run(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    _graph, diff = engine.process(topology())
    assert diff.baseline_updated and not diff.suspect_reasons


# ----------------------------------------------------------- Phase 3: H8
def test_filter_graph_by_area_promotes_parallel_link_in_target_area():
    from src.graph_engine import filter_graph_by_area

    engine = GraphEngine.__new__(GraphEngine)
    g = engine.build_graph(
        {
            "metadata": {"areas": ["0.0.0.0", "0.0.0.1"]},
            "nodes": [
                {"id": "10.0.0.1", "type": "router", "areas": ["0.0.0.0", "0.0.0.1"]},
                {"id": "10.0.0.2", "type": "router", "areas": ["0.0.0.0", "0.0.0.1"]},
            ],
            "edges": [
                {
                    "source": "10.0.0.1",
                    "target": "10.0.0.2",
                    "metric": 10,
                    "link_type": "point-to-point",
                    "area": "0.0.0.0",
                    "interface_address": "10.0.12.1",
                    "parallel_links": [
                        {
                            "metric": 20,
                            "link_type": "point-to-point",
                            "area": "0.0.0.1",
                            "interface_address": "10.1.12.1",
                        }
                    ],
                },
                {
                    "source": "10.0.0.2",
                    "target": "10.0.0.1",
                    "metric": 10,
                    "link_type": "point-to-point",
                    "area": "0.0.0.0",
                    "interface_address": "10.0.12.2",
                    "parallel_links": [
                        {
                            "metric": 20,
                            "link_type": "point-to-point",
                            "area": "0.0.0.1",
                            "interface_address": "10.1.12.2",
                        }
                    ],
                },
            ],
        }
    )
    a1 = filter_graph_by_area(g, "0.0.0.1")
    assert a1.has_edge("10.0.0.1", "10.0.0.2")
    assert a1.edges["10.0.0.1", "10.0.0.2"]["area"] == "0.0.0.1"
    assert a1.edges["10.0.0.1", "10.0.0.2"]["metric"] == 20
    assert "parallel_links" not in a1.edges["10.0.0.1", "10.0.0.2"]

    a0 = filter_graph_by_area(g, "0.0.0.0")
    assert a0.has_edge("10.0.0.1", "10.0.0.2")
    assert a0.edges["10.0.0.1", "10.0.0.2"]["area"] == "0.0.0.0"
    assert a0.edges["10.0.0.1", "10.0.0.2"]["metric"] == 10
    assert "parallel_links" not in a0.edges["10.0.0.1", "10.0.0.2"]


def test_compare_and_diff_te_detect_parallel_link_add_remove_metric_and_te_changes():
    engine = GraphEngine.__new__(GraphEngine)

    def make_graph(parallels):
        return engine.build_graph(
            {
                "metadata": {"areas": ["0.0.0.0"]},
                "nodes": [
                    {"id": "10.0.0.1", "type": "router", "areas": ["0.0.0.0"]},
                    {"id": "10.0.0.2", "type": "router", "areas": ["0.0.0.0"]},
                ],
                "edges": [
                    {
                        "source": "10.0.0.1",
                        "target": "10.0.0.2",
                        "metric": 10,
                        "link_type": "point-to-point",
                        "area": "0.0.0.0",
                        "interface_address": "10.12.1.1",
                        "te": {"te_metric": 10, "srlgs": [1], "local_ip": "10.12.1.1"},
                        "parallel_links": parallels,
                    }
                ],
            }
        )

    old = make_graph(
        [
            {
                "metric": 20,
                "link_type": "point-to-point",
                "area": "0.0.0.0",
                "interface_address": "10.12.2.1",
                "te": {"te_metric": 20, "srlgs": [2], "local_ip": "10.12.2.1"},
            }
        ]
    )
    added = make_graph(
        [
            {
                "metric": 20,
                "link_type": "point-to-point",
                "area": "0.0.0.0",
                "interface_address": "10.12.2.1",
                "te": {"te_metric": 20, "srlgs": [2], "local_ip": "10.12.2.1"},
            },
            {
                "metric": 30,
                "link_type": "point-to-point",
                "area": "0.0.0.0",
                "interface_address": "10.12.3.1",
            },
        ]
    )
    d_add = engine.compare(old, added)
    assert any(
        e.get("interface_address") == "10.12.3.1" and e["metric"] == 30
        for e in d_add.added_edges
    )

    removed = make_graph([])
    d_rem = engine.compare(old, removed)
    assert any(
        e.get("interface_address") == "10.12.2.1" and e["metric"] == 20
        for e in d_rem.removed_edges
    )

    changed = make_graph(
        [
            {
                "metric": 50,
                "link_type": "point-to-point",
                "area": "0.0.0.0",
                "interface_address": "10.12.2.1",
                "te": {"te_metric": 20, "srlgs": [2, 99], "local_ip": "10.12.2.1"},
            }
        ]
    )
    d_chg = engine.compare(old, changed)
    assert any(
        m.get("interface_address") == "10.12.2.1"
        and m["old_metric"] == 20
        and m["new_metric"] == 50
        for m in d_chg.changed_metrics
    )
    assert any(
        t.get("local_ip") == "10.12.2.1"
        and t["changes"]["srlgs"] == {"old": [2], "new": [2, 99]}
        for t in d_chg.changed_te
    )


def test_rotate_state_keeps_current_file_intact_and_copies_to_previous(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    before = engine.current_path.read_text(encoding="utf-8")

    assert engine.rotate_state() is True
    assert engine.current_path.exists()
    assert engine.previous_path.exists()
    assert engine.current_path.read_text(encoding="utf-8") == before
    assert engine.previous_path.read_text(encoding="utf-8") == before


def test_rotate_state_skips_corrupt_current_and_preserves_valid_previous(tmp_path):
    engine = GraphEngine(tmp_path)
    engine.process(topology())
    engine.process(topology())
    valid_prev = engine.previous_path.read_text(encoding="utf-8")

    engine.current_path.write_text("{corrupt", encoding="utf-8")
    assert engine.rotate_state() is False
    assert engine.previous_path.read_text(encoding="utf-8") == valid_prev


def test_filter_graph_by_area_excludes_cross_area_abr_adjacency_issues():
    import networkx as nx

    from src.graph_engine import filter_graph_by_area

    g = nx.DiGraph()
    g.add_node("1.1.1.1", type="router", areas=["0.0.0.0", "0.0.0.1"])
    g.add_node("2.2.2.2", type="router", areas=["0.0.0.0"])
    g.add_node("3.3.3.3", type="router", areas=["0.0.0.1"])
    g.add_node("4.4.4.4", type="router", areas=["0.0.0.0", "0.0.0.1"])
    g.add_edge("1.1.1.1", "2.2.2.2", metric=10, area="0.0.0.0")
    g.add_edge("1.1.1.1", "3.3.3.3", metric=10, area="0.0.0.1")
    g.add_edge("1.1.1.1", "4.4.4.4", metric=10, area="0.0.0.0")
    g.graph["areas"] = ["0.0.0.0", "0.0.0.1"]
    g.graph["adjacency_issues"] = [
        {
            "router": "1.1.1.1",
            "neighbor": "2.2.2.2",
            "state": "ExStart",
            "in_lsdb": True,
        },
        {"router": "1.1.1.1", "neighbor": "3.3.3.3", "state": "Init", "in_lsdb": True},
        {
            "router": "1.1.1.1",
            "neighbor": "4.4.4.4",
            "area": "0.0.0.1",
            "state": "2-Way",
            "in_lsdb": True,
        },
        {"router": "1.1.1.1", "neighbor": "9.9.9.9", "state": "Init", "in_lsdb": False},
    ]

    view = filter_graph_by_area(g, "0.0.0.0")
    neighbors = [i["neighbor"] for i in view.graph["adjacency_issues"]]
    assert neighbors == ["2.2.2.2", "9.9.9.9"]


def test_changelog_rotates_with_bounded_backups(tmp_path):
    engine = GraphEngine(tmp_path, changelog_max_bytes=250, changelog_backup_count=2)
    for _ in range(8):
        engine.process(topology())

    assert engine.changelog_path.exists()
    assert (tmp_path / "changelog.jsonl.1").exists()
    assert (tmp_path / "changelog.jsonl.2").exists()
    assert not (tmp_path / "changelog.jsonl.3").exists()
    for candidate in (
        engine.changelog_path,
        tmp_path / "changelog.jsonl.1",
        tmp_path / "changelog.jsonl.2",
    ):
        for line in candidate.read_text(encoding="utf-8").splitlines():
            parsed = json.loads(line)
            assert "nodes" in parsed
