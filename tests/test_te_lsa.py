"""Unit tests for Type 10 Opaque Area TE & SRLG neutral model, vendor parsers, and merging."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from src.parser import OSPFParser, merge_lsdbs
from src.poller import FilePoller, PollingOptions
from src.vendors import get_profile
from src.vendors.base import Lsdb, TeLinkLsa
from src.vendors.cisco_style import CiscoStyleTextAdapter

SAMPLES_VYOS = Path(__file__).resolve().parents[1] / "samples" / "vyos"


def test_polling_options_opaque_te_defaults_false_and_enables() -> None:
    default_opts = PollingOptions.from_settings({})
    assert default_opts.opaque_te is False
    enabled_opts = PollingOptions.from_settings({"opaque_te": True})
    assert enabled_opts.opaque_te is True
    for vendor in (
        "cisco_ios",
        "cisco_xe",
        "cisco_xr",
        "arista_eos",
        "aruba_aoscx",
        "vyos",
        "juniper_junos",
    ):
        assert get_profile(vendor).command("opaque_te", None)


def test_merge_lsdbs_deduplicates_te_lsas_by_newer_seq_and_age() -> None:
    older = TeLinkLsa(
        adv_router="10.0.0.1",
        area="0.0.0.0",
        link_id="10.0.0.2",
        local_ip="10.12.0.1",
        remote_ip="10.12.0.2",
        te_metric=10,
        srlgs=[100],
        seq=0x80000001 - 0x100000000,
        age=200,
    )
    newer = TeLinkLsa(
        adv_router="10.0.0.1",
        area="0",
        link_id="10.0.0.2",
        local_ip="10.12.0.1",
        remote_ip="10.12.0.2",
        te_metric=25,
        srlgs=[100, 200],
        seq=0x80000003 - 0x100000000,
        age=50,
    )
    merged = merge_lsdbs([Lsdb(te_lsas=[older]), Lsdb(te_lsas=[newer])])
    assert len(merged.te_lsas) == 1
    assert merged.te_lsas[0].te_metric == 25
    assert merged.te_lsas[0].area == "0.0.0.0"
    assert merged.te_lsas[0].srlgs == [100, 200]


def test_file_poller_reads_optional_opaque_te_lsdb_txt(tmp_path) -> None:
    shutil.copytree(SAMPLES_VYOS, tmp_path / "vyos")
    raw = FilePoller(tmp_path / "vyos", device_type="vyos").poll()
    assert "Opaque Area Link" in raw.opaque_te
    parser = OSPFParser(device_type="vyos")
    lsdb = parser.parse_lsdb(
        raw.router, raw.network, raw.external, raw.nssa, raw.opaque_te
    )
    assert len(lsdb.te_lsas) == 1
    assert lsdb.te_lsas[0].te_metric == 15


def test_parse_frr_opaque_te_with_bandwidth_admin_group_and_srlg() -> None:
    raw = (SAMPLES_VYOS / "opaque_te_lsdb.txt").read_text(encoding="utf-8")
    lsas = CiscoStyleTextAdapter("VyOS/FRR").parse_opaque_te(raw, None)
    assert len(lsas) == 1
    te = lsas[0]
    assert te.adv_router == "10.0.0.1"
    assert te.area == "0.0.0.0"
    assert te.link_id == "10.0.0.2"
    assert te.local_ip == "10.12.0.1"
    assert te.remote_ip == "10.12.0.2"
    assert te.te_metric == 15
    assert te.max_bw_bps == pytest.approx(1_000_000_000.0)
    assert te.max_reservable_bw_bps == pytest.approx(800_000_000.0)
    assert len(te.unreserved_bw_bps) == 8
    assert te.unreserved_bw_bps[0] == pytest.approx(800_000_000.0)
    assert te.unreserved_bw_bps[7] == pytest.approx(400_000_000.0)
    assert te.admin_groups == 0xA
    assert te.srlgs == [100, 200]


def test_parse_cisco_ios_opaque_te_text() -> None:
    cisco_text = """
                OSPF Router with ID (10.0.0.1) (Process ID 1)

                Type-10 Opaque Link Area States (Area 0.0.0.1)

  LS age: 45
  LS Type: Opaque Area Link
  Link State ID: 1.0.0.2
  Opaque Type: 1
  Opaque ID: 2
  Advertising Router: 10.0.0.1
  LS Seq Number: 80000005

    MPLS TE link LSA
      Link Type: Point-to-Point
      Link ID: 10.0.0.4
      Interface Address: 10.14.0.1
      Neighbor Address: 10.14.0.2
      Admin. Group: 0x0000000f
      TE Metric: 50
      Physical Bandwidth: 1000000000 bits/sec
      Res. Global BW: 500000000 bits/sec
      Res. BW Priority 0: 500000000 bits/sec
      Res. BW Priority 1: 400000000 bits/sec
      Shared Risk Link Group: 300
      Shared Risk Link Group: 400, 300
"""
    lsas = CiscoStyleTextAdapter("Cisco IOS / IOS-XE").parse_opaque_te(cisco_text, "1")
    assert len(lsas) == 1
    te = lsas[0]
    assert te.area == "0.0.0.1"
    assert te.link_id == "10.0.0.4"
    assert te.local_ip == "10.14.0.1"
    assert te.remote_ip == "10.14.0.2"
    assert te.te_metric == 50
    assert te.admin_groups == 0xF
    assert te.max_bw_bps == pytest.approx(1_000_000_000.0)
    assert te.srlgs == [300, 400]


def test_parse_junos_opaque_te_text() -> None:
    junos_text = """
    OSPF database, Area 0.0.0.0
 Type       ID               Adv Rtr           Seq      Age  Opt  Cksum  Len
OpaqArea   1.0.0.5          10.0.0.5         0x80000004  120 0x22 0x1234 108
  Link (2), length 96:
    Link type (1), length 1: PointToPoint (1)
    Link ID (2), length 4: 10.0.0.6
    Local interface IP address (3), length 4: 10.56.0.1
    Remote interface IP address (4), length 4: 10.56.0.2
    Traffic engineering metric (5), length 4: 30
    Maximum bandwidth (6), length 4: 10Gbps
    Maximum reservable bandwidth (7), length 4: 8000Mbps
    Unreserved bandwidth (8), length 32:
      Priority 0: 8000Mbps, Priority 1: 7000Mbps
    Administrative group (9), length 4: 0x12
    Shared risk link group (138), length 8: 77 88
"""
    from src.vendors.genie_junos import parse_junos_opaque_te_text

    lsas = parse_junos_opaque_te_text(junos_text)
    assert len(lsas) == 1
    te = lsas[0]
    assert te.adv_router == "10.0.0.5"
    assert te.link_id == "10.0.0.6"
    assert te.local_ip == "10.56.0.1"
    assert te.remote_ip == "10.56.0.2"
    assert te.te_metric == 30
    assert te.max_bw_bps == pytest.approx(10_000_000_000.0)
    assert te.max_reservable_bw_bps == pytest.approx(8_000_000_000.0)
    assert te.admin_groups == 0x12
    assert te.srlgs == [77, 88]


def test_malformed_opaque_te_lsa_is_skipped_without_failing_poll() -> None:
    bad_text = """
                OSPF Router with ID (10.0.0.1)

                Opaque Area-Link States (Area 0.0.0.0)

  LS age: 10
  LS Type: Opaque Area Link
  Link State ID: 4.0.0.0
  Advertising Router: 10.0.0.1
  Opaque Type: Router Information (4)
    Some broken line
    Maximum Bandwidth: not-a-number
    Shared Risk Link Group: abc
"""
    assert CiscoStyleTextAdapter("VyOS/FRR").parse_opaque_te(bad_text, None) == []


@pytest.mark.parametrize(
    "text, expected",
    [
        ("1000000 kbits/sec", 1_000_000_000.0),
        ("1000 Mbits/sec", 1_000_000_000.0),
        ("10 Gbits/sec", 10_000_000_000.0),
        ("125000000 Bps", 1_000_000_000.0),
        ("125000000 B/s", 1_000_000_000.0),
        ("1000000000 b/s", 1_000_000_000.0),
        ("1000000000 bps", 1_000_000_000.0),
        ("125000 kbytes/sec", 1_000_000_000.0),
        ("125 Mbytes/sec", 1_000_000_000.0),
        ("1.25 Gbytes/sec", 10_000_000_000.0),
        ("1.25e+08 (bytes/sec)", 1_000_000_000.0),
        ("8000Mbps", 8_000_000_000.0),
        ("10Gbps", 10_000_000_000.0),
        ("125000000", 1_000_000_000.0),
        ("nan", None),
        ("inf", None),
        ("1e999", None),
    ],
)
def test_parse_te_bandwidth_bps_units(text: str, expected: float | None) -> None:
    from src.vendors.base import parse_te_bandwidth_bps

    got = parse_te_bandwidth_bps(text)
    if expected is None:
        assert got is None
    else:
        assert got == pytest.approx(expected)


def test_non_te_opaque_type_8_lsa_is_ignored_in_cisco_style_and_junos() -> None:
    from src.vendors.genie_junos import parse_junos_opaque_te_text

    frr_raw = (SAMPLES_VYOS / "opaque_te_lsdb.txt").read_text(encoding="utf-8")
    _, second_block = frr_raw.split(
        "  LS age: 120\n  Options: 0x2  : *|-|-|-|-|-|E|-\n  LS Type: Opaque Area Link\n  Link State ID: 1.0.0.1",
        1,
    )
    type8_block = (
        "  LS age: 120\n  Options: 0x2  : *|-|-|-|-|-|E|-\n"
        "  LS Type: Opaque Area Link\n  Link State ID: 8.0.0.1"
        + second_block.replace(
            "Opaque Type: Traffic Engineering (1)", "Opaque Type: 8"
        ).replace("Traffic Engineering Metric: 15", "Traffic Engineering Metric: 99")
    )
    frr_lsas = CiscoStyleTextAdapter("VyOS/FRR").parse_opaque_te(
        frr_raw + "\n" + type8_block, None
    )
    assert len(frr_lsas) == 1
    assert frr_lsas[0].te_metric == 15

    junos_text = """
    OSPF database, Area 0.0.0.0
 Type       ID               Adv Rtr           Seq      Age  Opt  Cksum  Len
OpaqArea   1.0.0.5          10.0.0.5         0x80000004  120 0x22 0x1234 108
  Link (2), length 96:
    Link type (1), length 1: PointToPoint (1)
    Link ID (2), length 4: 10.0.0.6
    Traffic engineering metric (5), length 4: 30
OpaqArea   8.0.0.1          10.0.0.5         0x80000005  120 0x22 0x5678 108
  Link (2), length 96:
    Link type (1), length 1: PointToPoint (1)
    Link ID (2), length 4: 10.0.0.6
    Traffic engineering metric (5), length 4: 99
"""
    junos_lsas = parse_junos_opaque_te_text(junos_text)
    assert len(junos_lsas) == 1
    assert junos_lsas[0].te_metric == 30


def test_te_attaches_to_matching_parallel_link_by_local_ip() -> None:
    from src.vendors.base import KIND_P2P, LinkRecord, RouterLsa

    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        metric=10,
                        link_data="10.12.1.1",
                    ),
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        metric=20,
                        link_data="10.12.2.1",
                    ),
                ],
            ),
            RouterLsa(
                router_id="10.0.0.2",
                area="0.0.0.0",
                links=[
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.1",
                        metric=10,
                        link_data="10.12.1.2",
                    ),
                ],
            ),
        ],
        te_lsas=[
            TeLinkLsa(
                adv_router="10.0.0.1",
                area="0.0.0.0",
                link_id="10.0.0.2",
                local_ip="10.12.2.1",
                remote_ip="10.12.2.2",
                te_metric=55,
                max_bw_bps=1_000_000_000.0,
                srlgs=[42],
            )
        ],
    )
    parsed = OSPFParser.build_topology(lsdb)
    edge = next(
        e
        for e in parsed["edges"]
        if e["source"] == "10.0.0.1" and e["target"] == "10.0.0.2"
    )
    assert edge["parallel_links"][0]["te"]["te_metric"] == 55
    assert edge["parallel_links"][0]["te"]["srlgs"] == [42]


def test_compare_detects_te_metric_bandwidth_and_srlg_changes(tmp_path) -> None:
    from src.graph_engine import GraphEngine
    from src.vendors.base import KIND_P2P, LinkRecord, RouterLsa

    def make_graph(te_metric: int, bw: float, srlgs: list[int]):
        lsdb = Lsdb(
            router_lsas=[
                RouterLsa(
                    "10.0.0.1",
                    "0.0.0.0",
                    [LinkRecord(KIND_P2P, "10.0.0.2", 10, "10.12.0.1")],
                ),
                RouterLsa(
                    "10.0.0.2",
                    "0.0.0.0",
                    [LinkRecord(KIND_P2P, "10.0.0.1", 10, "10.12.0.2")],
                ),
            ],
            te_lsas=[
                TeLinkLsa(
                    adv_router="10.0.0.1",
                    area="0.0.0.0",
                    link_id="10.0.0.2",
                    local_ip="10.12.0.1",
                    te_metric=te_metric,
                    max_bw_bps=bw,
                    srlgs=srlgs,
                )
            ],
        )
        return GraphEngine(data_dir=tmp_path).build_graph(
            OSPFParser.build_topology(lsdb)
        )

    engine = GraphEngine(data_dir=tmp_path)
    g1 = make_graph(10, 1_000_000_000.0, [100])
    assert engine.compare(None, g1).changed_te == []

    g2 = make_graph(50, 2_000_000_000.0, [100, 200])
    diff = engine.compare(g1, g2)
    assert diff.has_changes is True
    assert len(diff.changed_te) == 1
    chg = diff.changed_te[0]["changes"]
    assert chg["te_metric"] == {"old": 10, "new": 50}
    assert chg["max_bw_bps"] == {"old": 1_000_000_000.0, "new": 2_000_000_000.0}
    assert chg["srlgs"] == {"old": [100], "new": [100, 200]}


def test_correlation_flags_srlg_shared_risk_on_ecmp_paths(tmp_path) -> None:
    from src.correlation import SRLG_SHARED_RISK, WARNING, correlate
    from src.explorer import build_scene
    from src.graph_engine import GraphEngine, TopologyDiff
    from src.vendors.base import KIND_P2P, LinkRecord, RouterLsa

    # Diamond topology: R1 -> R2 -> R4 (cost 20, srlg 100) and R1 -> R3 -> R4 (cost 20, srlg 100)
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                "10.0.0.1",
                "0.0.0.0",
                [
                    LinkRecord(KIND_P2P, "10.0.0.2", 10, "10.12.0.1"),
                    LinkRecord(KIND_P2P, "10.0.0.3", 10, "10.13.0.1"),
                ],
            ),
            RouterLsa(
                "10.0.0.2",
                "0.0.0.0",
                [
                    LinkRecord(KIND_P2P, "10.0.0.1", 10, "10.12.0.2"),
                    LinkRecord(KIND_P2P, "10.0.0.4", 10, "10.24.0.2"),
                ],
            ),
            RouterLsa(
                "10.0.0.3",
                "0.0.0.0",
                [
                    LinkRecord(KIND_P2P, "10.0.0.1", 10, "10.13.0.3"),
                    LinkRecord(KIND_P2P, "10.0.0.4", 10, "10.34.0.3"),
                ],
            ),
            RouterLsa(
                "10.0.0.4",
                "0.0.0.0",
                [
                    LinkRecord(KIND_P2P, "10.0.0.2", 10, "10.24.0.4"),
                    LinkRecord(KIND_P2P, "10.0.0.3", 10, "10.34.0.4"),
                ],
            ),
        ],
        te_lsas=[
            TeLinkLsa("10.0.0.1", "0.0.0.0", "10.0.0.2", "10.12.0.1", srlgs=[100]),
            TeLinkLsa("10.0.0.1", "0.0.0.0", "10.0.0.3", "10.13.0.1", srlgs=[100]),
        ],
    )
    graph = GraphEngine(data_dir=tmp_path).build_graph(OSPFParser.build_topology(lsdb))
    report = correlate(graph)
    srlg_warns = [f for f in report.findings if f.kind == SRLG_SHARED_RISK]
    assert len(srlg_warns) >= 1
    assert any(
        f.severity == WARNING and 100 in (f.data.get("shared_srlgs") or [])
        for f in srlg_warns
    )

    scene = build_scene(graph, TopologyDiff())
    assert 100 in scene["meta"]["srlgs"]


def test_te_attaches_to_primary_link_when_parallel_links_exist() -> None:
    from src.vendors.base import KIND_P2P, LinkRecord, RouterLsa

    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        metric=10,
                        link_data="10.12.1.1",
                    ),
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        metric=20,
                        link_data="10.12.2.1",
                    ),
                ],
            ),
            RouterLsa(
                router_id="10.0.0.2",
                area="0.0.0.0",
                links=[
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.1",
                        metric=10,
                        link_data="10.12.1.2",
                    ),
                ],
            ),
        ],
        te_lsas=[
            TeLinkLsa(
                adv_router="10.0.0.1",
                area="0.0.0.0",
                link_id="10.0.0.2",
                local_ip="10.12.1.1",
                remote_ip="10.12.1.2",
                te_metric=15,
                max_bw_bps=10_000_000_000.0,
                srlgs=[100],
            )
        ],
    )
    parsed = OSPFParser.build_topology(lsdb)
    edge = next(
        e
        for e in parsed["edges"]
        if e["source"] == "10.0.0.1" and e["target"] == "10.0.0.2"
    )
    assert edge["te"]["te_metric"] == 15
    assert edge["te"]["local_ip"] == "10.12.1.1"
    assert edge["te"]["srlgs"] == [100]
    assert "te" not in edge["parallel_links"][0]


def test_te_parallel_and_primary_attachment_is_order_independent() -> None:
    from src.vendors.base import KIND_P2P, LinkRecord, RouterLsa

    def make_lsdb(te_lsas: list[TeLinkLsa]) -> Lsdb:
        return Lsdb(
            router_lsas=[
                RouterLsa(
                    router_id="10.0.0.1",
                    area="0.0.0.0",
                    links=[
                        LinkRecord(
                            kind=KIND_P2P,
                            link_id="10.0.0.2",
                            metric=10,
                            link_data="10.12.1.1",
                        ),
                        LinkRecord(
                            kind=KIND_P2P,
                            link_id="10.0.0.2",
                            metric=20,
                            link_data="10.12.2.1",
                        ),
                    ],
                ),
                RouterLsa(
                    router_id="10.0.0.2",
                    area="0.0.0.0",
                    links=[
                        LinkRecord(
                            kind=KIND_P2P,
                            link_id="10.0.0.1",
                            metric=10,
                            link_data="10.12.1.2",
                        ),
                    ],
                ),
            ],
            te_lsas=te_lsas,
        )

    primary_te = TeLinkLsa(
        adv_router="10.0.0.1",
        area="0.0.0.0",
        link_id="10.0.0.2",
        local_ip="10.12.1.1",
        remote_ip="10.12.1.2",
        te_metric=15,
        srlgs=[100],
    )
    secondary_te = TeLinkLsa(
        adv_router="10.0.0.1",
        area="0.0.0.0",
        link_id="10.0.0.2",
        local_ip="10.12.2.1",
        remote_ip="10.12.2.2",
        te_metric=55,
        srlgs=[42],
    )

    sec_only_parsed = OSPFParser.build_topology(make_lsdb([secondary_te]))
    sec_only_edge = next(
        e
        for e in sec_only_parsed["edges"]
        if e["source"] == "10.0.0.1" and e["target"] == "10.0.0.2"
    )
    assert "te" not in sec_only_edge
    assert sec_only_edge["parallel_links"][0]["te"]["te_metric"] == 55
    assert sec_only_edge["parallel_links"][0]["te"]["srlgs"] == [42]

    first = next(
        e
        for e in OSPFParser.build_topology(make_lsdb([primary_te, secondary_te]))[
            "edges"
        ]
        if e["source"] == "10.0.0.1" and e["target"] == "10.0.0.2"
    )
    second = next(
        e
        for e in OSPFParser.build_topology(make_lsdb([secondary_te, primary_te]))[
            "edges"
        ]
        if e["source"] == "10.0.0.1" and e["target"] == "10.0.0.2"
    )
    for edge in (first, second):
        assert edge["te"]["te_metric"] == 15
        assert edge["te"]["local_ip"] == "10.12.1.1"
        assert edge["te"]["srlgs"] == [100]
        assert edge["parallel_links"][0]["te"]["te_metric"] == 55
        assert edge["parallel_links"][0]["te"]["local_ip"] == "10.12.2.1"
        assert edge["parallel_links"][0]["te"]["srlgs"] == [42]


def _add_bidir_edge(
    graph,
    u: str,
    v: str,
    *,
    metric: int = 10,
    area: str = "0.0.0.0",
    srlgs: list[int] | None = None,
    parallel_links: list[dict] | None = None,
) -> None:
    graph.add_node(u, type="router", areas=[area])
    graph.add_node(v, type="router", areas=[area])
    te = {"srlgs": list(srlgs)} if srlgs else None
    attrs: dict = {"metric": metric, "area": area, "link_type": "point-to-point"}
    if te:
        attrs["te"] = te
    if parallel_links is not None:
        attrs["parallel_links"] = [dict(p) for p in parallel_links]
    graph.add_edge(u, v, **attrs)
    rev: dict = {"metric": metric, "area": area, "link_type": "point-to-point"}
    if te:
        rev["te"] = dict(te)
    if parallel_links is not None:
        rev["parallel_links"] = [dict(p) for p in parallel_links]
    graph.add_edge(v, u, **rev)


def test_srlg_findings_short_circuits_without_spf_when_no_srlgs(monkeypatch) -> None:
    import networkx as nx

    from src.correlation import srlg_findings

    graph = nx.DiGraph()
    _add_bidir_edge(graph, "10.0.0.1", "10.0.0.2", metric=10)
    _add_bidir_edge(graph, "10.0.0.1", "10.0.0.3", metric=10)
    _add_bidir_edge(graph, "10.0.0.2", "10.0.0.4", metric=10)
    _add_bidir_edge(graph, "10.0.0.3", "10.0.0.4", metric=10)

    def _boom(*_args, **_kwargs):
        raise AssertionError("spf should not be called when no edge carries SRLGs")

    monkeypatch.setattr("src.correlation.spf", _boom)
    assert srlg_findings(graph) == []


def test_srlg_findings_ignores_inactive_higher_metric_parallel_link_srlg() -> None:
    import networkx as nx

    from src.correlation import srlg_findings

    graph = nx.DiGraph()
    backup = [{"metric": 50, "area": "0.0.0.0", "te": {"srlgs": [100]}}]
    _add_bidir_edge(graph, "10.0.0.1", "10.0.0.2", metric=10, parallel_links=backup)
    _add_bidir_edge(graph, "10.0.0.1", "10.0.0.3", metric=10, parallel_links=backup)
    _add_bidir_edge(graph, "10.0.0.2", "10.0.0.4", metric=10)
    _add_bidir_edge(graph, "10.0.0.3", "10.0.0.4", metric=10)

    assert srlg_findings(graph) == []


def test_srlg_findings_ignores_diverse_equal_metric_parallel_links() -> None:
    import networkx as nx

    from src.correlation import srlg_findings

    graph = nx.DiGraph()
    _add_bidir_edge(
        graph,
        "10.0.0.1",
        "10.0.0.2",
        metric=10,
        srlgs=[100],
        parallel_links=[{"metric": 10, "area": "0.0.0.0", "te": {"srlgs": [200]}}],
    )
    _add_bidir_edge(graph, "10.0.0.1", "10.0.0.3", metric=10, srlgs=[100])
    _add_bidir_edge(graph, "10.0.0.2", "10.0.0.4", metric=10)
    _add_bidir_edge(graph, "10.0.0.3", "10.0.0.4", metric=10)

    assert srlg_findings(graph) == []


def test_srlg_findings_no_false_positive_above_16_ecmp_paths() -> None:
    import networkx as nx

    from src.correlation import SRLG_SHARED_RISK, srlg_findings

    def _make_graph(last_has_srlg: bool):
        g = nx.DiGraph()
        src, dst = "10.0.0.1", "10.0.255.1"
        for i in range(1, 18):
            mid = f"10.0.1.{i}"
            srlgs = [100] if (i <= 16 or last_has_srlg) else None
            _add_bidir_edge(g, src, mid, metric=10, srlgs=srlgs)
            _add_bidir_edge(g, mid, dst, metric=10)
        return g

    # 17th branch has no SRLG 100 -> must NOT report shared risk despite 16-path cap
    no_risk = [
        f
        for f in srlg_findings(_make_graph(False))
        if f.kind == SRLG_SHARED_RISK
        and f.router == "10.0.0.1"
        and f.subject == "10.0.255.1"
    ]
    assert no_risk == []

    # All 17 branches carry SRLG 100 -> reports exact ecmp_paths=17
    risk = [
        f
        for f in srlg_findings(_make_graph(True))
        if f.kind == SRLG_SHARED_RISK
        and f.router == "10.0.0.1"
        and f.subject == "10.0.255.1"
    ]
    assert len(risk) == 1
    assert risk[0].data["shared_srlgs"] == [100]
    assert risk[0].data["ecmp_paths"] == 17


def test_srlg_findings_scopes_spf_per_area() -> None:
    import networkx as nx

    from src.correlation import srlg_findings

    graph = nx.DiGraph()
    _add_bidir_edge(
        graph, "10.0.0.1", "10.0.0.2", metric=10, area="0.0.0.0", srlgs=[100]
    )
    _add_bidir_edge(graph, "10.0.0.2", "10.0.0.4", metric=10, area="0.0.0.0")
    _add_bidir_edge(
        graph, "10.0.0.1", "10.0.0.3", metric=10, area="0.0.0.1", srlgs=[100]
    )
    _add_bidir_edge(graph, "10.0.0.3", "10.0.0.4", metric=10, area="0.0.0.1")
    graph.nodes["10.0.0.1"]["areas"] = ["0.0.0.0", "0.0.0.1"]
    graph.nodes["10.0.0.4"]["areas"] = ["0.0.0.0", "0.0.0.1"]

    assert srlg_findings(graph) == []


def test_srlg_findings_detects_shared_srlg_on_equal_metric_parallel_links() -> None:
    import networkx as nx

    from src.correlation import SRLG_SHARED_RISK, WARNING, srlg_findings

    graph = nx.DiGraph()
    _add_bidir_edge(
        graph,
        "10.0.0.1",
        "10.0.0.2",
        metric=10,
        srlgs=[100],
        parallel_links=[{"metric": 10, "area": "0.0.0.0", "te": {"srlgs": [100]}}],
    )
    findings = [f for f in srlg_findings(graph) if f.kind == SRLG_SHARED_RISK]
    assert any(
        f.router == "10.0.0.1"
        and f.subject == "10.0.0.2"
        and f.severity == WARNING
        and f.data["shared_srlgs"] == [100]
        and f.data["ecmp_paths"] == 2
        for f in findings
    )


def test_parse_hex_srlgs_in_cisco_style_and_junos() -> None:
    from src.vendors.genie_junos import parse_junos_opaque_te_text

    cisco_raw = """
                OSPF Router with ID (10.0.0.1)

                Opaque Area-Link States (Area 0.0.0.0)

  LS age: 120
  LS Type: Opaque Area Link
  Link State ID: 1.0.0.1
  Advertising Router: 10.0.0.1
  Opaque Type: Traffic Engineering (1)
    Link ID: 10.0.0.2
    Local Interface IP Address: 10.12.0.1
    Shared Risk Link Group: 0x64, 200
"""
    [cisco_te] = CiscoStyleTextAdapter("VyOS/FRR").parse_opaque_te(cisco_raw, None)
    assert cisco_te.srlgs == [100, 200]

    junos_raw = """
    OSPF database, Area 0.0.0.0
 Type       ID               Adv Rtr           Seq      Age  Opt  Cksum  Len
OpaqArea   1.0.0.5          10.0.0.5         0x80000004  120 0x22 0x1234 108
  Link (2), length 96:
    Link type (1), length 1: PointToPoint (1)
    Link ID (2), length 4: 10.0.0.6
    Local interface IP address (3), length 4: 10.56.0.1
    Shared risk link group (138), length 8: 0x64 200
"""
    [junos_te] = parse_junos_opaque_te_text(junos_raw)
    assert junos_te.srlgs == [100, 200]


def test_junos_opaque_te_flushes_before_following_non_opaque_lsa() -> None:
    from src.vendors.genie_junos import parse_junos_opaque_te_text

    junos_raw = """
    OSPF database, Area 0.0.0.0
 Type       ID               Adv Rtr           Seq      Age  Opt  Cksum  Len
OpaqArea   1.0.0.5          10.0.0.5         0x80000004  120 0x22 0x1234 108
  Link (2), length 96:
    Link ID (2), length 4: 10.0.0.6
    Local interface IP address (3), length 4: 10.56.0.1
Router  *10.0.0.1        10.0.0.1         0x80000005   120  0x22 0x1234  60
    Link ID (2), length 4: 10.9.9.9
"""
    [junos_te] = parse_junos_opaque_te_text(junos_raw)
    assert junos_te.link_id == "10.0.0.6"
