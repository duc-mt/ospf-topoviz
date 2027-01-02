"""
==============================================================================
Module Name:   test_parser.py
Description:   Source module test_parser.py.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-10
Version:       1.0.0
License:       MIT
==============================================================================
Usage:         python3 test_parser.py [options]
Notes:         Requires Python 3.8+
==============================================================================
"""

from __future__ import annotations

from src.parser import OSPFParser
from src.vendors.base import (
    KIND_P2P,
    KIND_STUB,
    KIND_TRANSIT,
    KIND_VIRTUAL,
    LinkRecord,
    Lsdb,
    NeighborRecord,
    NetworkLsa,
    RouterLsa,
    SourceDetail,
)


def _parser() -> OSPFParser:
    return OSPFParser("vyos")


def _simple_lsdb() -> Lsdb:
    """2 routers + 1 transit network — the canonical test topology."""
    return Lsdb(
        process_ids=["1"],
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(kind=KIND_P2P, link_id="10.0.0.2", metric=10),
                    LinkRecord(kind=KIND_TRANSIT, link_id="192.168.1.1", metric=1),
                    LinkRecord(
                        kind=KIND_STUB, link_id="10.0.0.100", metric=5
                    ),  # must be ignored
                ],
            ),
            RouterLsa(
                router_id="10.0.0.2",
                area="0.0.0.0",
                links=[
                    LinkRecord(kind=KIND_P2P, link_id="10.0.0.1", metric=20),
                ],
            ),
        ],
        network_lsas=[
            NetworkLsa(
                address="192.168.1.1",
                dr="10.0.0.1",
                area="0.0.0.0",
                mask="255.255.255.0",
                attached=["10.0.0.1", "10.0.0.2"],
            ),
        ],
    )


# ----------------------------------------------------------------- stub links
def test_stub_links_are_not_graphed():
    parsed = _parser()._build(_simple_lsdb())
    node_ids = {n["id"] for n in parsed["nodes"]}
    edge_targets = {e["target"] for e in parsed["edges"]}
    assert "10.0.0.100" not in node_ids
    assert "10.0.0.100" not in edge_targets


# --------------------------------------------------------- parallel edge logic
def test_parallel_edge_keeps_lower_metric():
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(kind=KIND_P2P, link_id="10.0.0.2", metric=100),
                    LinkRecord(
                        kind=KIND_P2P, link_id="10.0.0.2", metric=10
                    ),  # lower — must win
                ],
            ),
        ]
    )
    parsed = _parser()._build(lsdb)
    edge_metrics = {(e["source"], e["target"]): e["metric"] for e in parsed["edges"]}
    assert edge_metrics[("10.0.0.1", "10.0.0.2")] == 10


def test_parallel_edge_equal_metric_is_idempotent():
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(kind=KIND_P2P, link_id="10.0.0.2", metric=10),
                    LinkRecord(kind=KIND_P2P, link_id="10.0.0.2", metric=10),
                ],
            ),
        ]
    )
    parsed = _parser()._build(lsdb)
    edges = [(e["source"], e["target"]) for e in parsed["edges"]]
    assert edges.count(("10.0.0.1", "10.0.0.2")) == 1  # no duplicate


def test_parallel_links_with_different_interface_addresses_are_remembered():
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        link_data="10.1.0.1",
                        metric=100,
                    ),
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        link_data="10.2.0.1",
                        metric=10,
                    ),
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        link_data="10.2.0.1",
                        metric=10,
                    ),  # same link twice
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        link_data="10.3.0.1",
                        metric=30,
                    ),
                ],
            ),
        ]
    )
    edge = next(
        e
        for e in _parser()._build(lsdb)["edges"]
        if (e["source"], e["target"]) == ("10.0.0.1", "10.0.0.2")
    )
    assert edge["metric"] == 10 and edge["interface_address"] == "10.2.0.1"
    assert sorted(p["interface_address"] for p in edge["parallel_links"]) == [
        "10.1.0.1",
        "10.3.0.1",
    ]


def test_a_single_link_seen_twice_is_not_a_parallel_link():
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[LinkRecord(kind=KIND_P2P, link_id="10.0.0.2", metric=10)] * 2,
            ),
        ]
    )
    edge = next(
        e
        for e in _parser()._build(lsdb)["edges"]
        if (e["source"], e["target"]) == ("10.0.0.1", "10.0.0.2")
    )
    assert "parallel_links" not in edge


# ---------------------------------------------------------- None metric guard
def test_none_metric_link_is_skipped_not_raised():
    """A None metric must be silently dropped — _add_edge must not raise TypeError."""
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(kind=KIND_P2P, link_id="10.0.0.2", metric=None),
                    LinkRecord(kind=KIND_P2P, link_id="10.0.0.3", metric=5),
                ],
            ),
        ]
    )
    parsed = _parser()._build(lsdb)
    edge_pairs = {(e["source"], e["target"]) for e in parsed["edges"]}
    assert ("10.0.0.1", "10.0.0.2") not in edge_pairs  # None metric skipped
    assert ("10.0.0.1", "10.0.0.3") in edge_pairs  # valid edge present


# ------------------------------------------------------------- node upsert
def test_upsert_node_merges_areas():
    """A router seen in two areas accumulates both."""
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                "10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(KIND_P2P, "10.0.0.2", 10),
                ],
            ),
            RouterLsa(
                "10.0.0.1",
                area="0.0.0.1",
                links=[
                    LinkRecord(KIND_P2P, "10.0.0.3", 10),
                ],
            ),
        ]
    )
    parsed = _parser()._build(lsdb)
    r1 = next(n for n in parsed["nodes"] if n["id"] == "10.0.0.1")
    assert set(r1["areas"]) == {"0.0.0.0", "0.0.0.1"}


def test_resolved_flag_set_for_lsa_owner():
    parsed = _parser()._build(_simple_lsdb())
    by_id = {n["id"]: n for n in parsed["nodes"]}
    assert by_id["10.0.0.1"]["resolved"] is True
    assert by_id["10.0.0.2"]["resolved"] is True


# ----------------------------------------------------------- metadata fields
def test_metadata_fields_are_populated():
    parsed = _parser()._build(_simple_lsdb())
    meta = parsed["metadata"]
    assert meta["device_type"] == "vyos"
    assert meta["router_lsas"] == 2
    assert meta["network_lsas"] == 1
    assert "0.0.0.0" in meta["areas"]
    assert "parsed_at" in meta


# --------------------------------------------------------------- transit net
def test_transit_network_node_created_from_type2_lsa():
    parsed = _parser()._build(_simple_lsdb())
    net = next(n for n in parsed["nodes"] if n["type"] == "network")
    assert net["id"] == "net-192.168.1.1"
    assert net["prefix"] == "192.168.1.0/24"
    assert net["dr"] == "10.0.0.1"
    assert net["resolved"] is True


def test_attachment_edges_have_zero_metric():
    parsed = _parser()._build(_simple_lsdb())
    attachments = [e for e in parsed["edges"] if e["link_type"] == "attachment"]
    assert attachments
    assert all(e["metric"] == 0 for e in attachments)


# ------------------------------------------------- interface addresses on edges
def test_link_data_becomes_interface_address_on_the_edge():
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                "10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(KIND_P2P, "10.0.0.2", 10, link_data="10.12.0.1"),
                    LinkRecord(KIND_TRANSIT, "192.168.1.1", 1, link_data="192.168.1.1"),
                    LinkRecord(KIND_P2P, "10.0.0.9", 5),  # platform gave no address
                ],
            ),
        ],
        network_lsas=[
            NetworkLsa(
                "192.168.1.1",
                dr="10.0.0.1",
                area="0.0.0.0",
                mask="/24",
                attached=["10.0.0.1"],
            )
        ],
    )
    edges = {(e["source"], e["target"]): e for e in _parser()._build(lsdb)["edges"]}
    assert edges[("10.0.0.1", "10.0.0.2")]["interface_address"] == "10.12.0.1"
    assert edges[("10.0.0.1", "net-192.168.1.1")]["interface_address"] == "192.168.1.1"
    assert "interface_address" not in edges[("10.0.0.1", "10.0.0.9")]
    # attachments are described by the network LSA, not by a router interface
    assert "interface_address" not in edges[("net-192.168.1.1", "10.0.0.1")]


def test_lower_metric_parallel_link_brings_its_own_interface_address():
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                "10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(KIND_P2P, "10.0.0.2", 100, link_data="10.1.0.1"),
                    LinkRecord(
                        KIND_P2P, "10.0.0.2", 10, link_data="10.2.0.1"
                    ),  # cheaper link wins, address included
                ],
            )
        ]
    )
    (edge,) = _parser()._build(lsdb)["edges"]
    assert (edge["metric"], edge["interface_address"]) == (10, "10.2.0.1")


def test_apply_details_matches_neighbor_to_segment_by_subnet():
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                "10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(
                        KIND_TRANSIT, "192.168.1.1", 10, link_data="192.168.1.1"
                    ),
                    LinkRecord(
                        KIND_TRANSIT, "192.168.2.1", 10, link_data="192.168.2.1"
                    ),
                ],
            ),
            RouterLsa(
                "10.0.0.2",
                area="0.0.0.0",
                links=[
                    LinkRecord(
                        KIND_TRANSIT, "192.168.1.1", 10, link_data="192.168.1.2"
                    ),
                    LinkRecord(
                        KIND_TRANSIT, "192.168.2.1", 10, link_data="192.168.2.2"
                    ),
                ],
            ),
        ],
        network_lsas=[
            NetworkLsa(
                "192.168.1.1",
                dr="10.0.0.1",
                area="0.0.0.0",
                mask="255.255.255.0",
                attached=["10.0.0.1", "10.0.0.2"],
            ),
            NetworkLsa(
                "192.168.2.1",
                dr="10.0.0.1",
                area="0.0.0.0",
                mask="255.255.255.0",
                attached=["10.0.0.1", "10.0.0.2"],
            ),
        ],
    )
    detail = SourceDetail(
        name="r1",
        router_id="10.0.0.1",
        neighbors_known=True,
        neighbors=[
            NeighborRecord(
                router_id="10.0.0.2",
                state="Full",
                interface="eth1",
                address="192.168.1.2",
            ),
            NeighborRecord(
                router_id="10.0.0.2",
                state="ExStart",
                interface="eth2",
                address="192.168.2.2",
            ),
        ],
    )
    edges = {
        (e["source"], e["target"]): e
        for e in OSPFParser.build_topology(lsdb, details=[detail])["edges"]
    }
    assert edges[("10.0.0.1", "net-192.168.1.1")]["interface"] == "eth1"
    assert edges[("10.0.0.1", "net-192.168.1.1")]["nbr_state"] == "Full"
    assert edges[("10.0.0.1", "net-192.168.2.1")]["interface"] == "eth2"
    assert edges[("10.0.0.1", "net-192.168.2.1")]["nbr_state"] == "ExStart"


def test_apply_details_distinguishes_transit_neighbor_from_p2p_link_by_subnet():
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                "10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(KIND_P2P, "10.0.0.2", 10, link_data="10.12.0.1"),
                    LinkRecord(
                        KIND_TRANSIT, "192.168.1.1", 10, link_data="192.168.1.1"
                    ),
                ],
            ),
            RouterLsa(
                "10.0.0.2",
                area="0.0.0.0",
                links=[
                    LinkRecord(KIND_P2P, "10.0.0.1", 10, link_data="10.12.0.2"),
                    LinkRecord(
                        KIND_TRANSIT, "192.168.1.1", 10, link_data="192.168.1.2"
                    ),
                ],
            ),
        ],
        network_lsas=[
            NetworkLsa(
                "192.168.1.1",
                dr="10.0.0.1",
                area="0.0.0.0",
                mask="255.255.255.0",
                attached=["10.0.0.1", "10.0.0.2"],
            ),
        ],
    )
    detail = SourceDetail(
        name="r1",
        router_id="10.0.0.1",
        neighbors_known=True,
        neighbors=[
            NeighborRecord(
                router_id="10.0.0.2",
                state="Full",
                interface="eth0",
                address="10.12.0.2",
            ),
            NeighborRecord(
                router_id="10.0.0.2",
                state="ExStart",
                interface="eth1",
                address="192.168.1.2",
            ),
        ],
    )
    edges = {
        (e["source"], e["target"]): e
        for e in OSPFParser.build_topology(lsdb, details=[detail])["edges"]
    }
    assert edges[("10.0.0.1", "10.0.0.2")]["interface"] == "eth0"
    assert edges[("10.0.0.1", "10.0.0.2")]["nbr_state"] == "Full"
    assert edges[("10.0.0.1", "net-192.168.1.1")]["interface"] == "eth1"
    assert edges[("10.0.0.1", "net-192.168.1.1")]["nbr_state"] == "ExStart"


def test_parallel_links_preserve_area_and_link_type_across_areas():
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        link_data="10.0.12.1",
                        metric=10,
                    )
                ],
            ),
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.1",
                links=[
                    LinkRecord(
                        kind=KIND_P2P,
                        link_id="10.0.0.2",
                        link_data="10.1.12.1",
                        metric=20,
                    )
                ],
            ),
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.2",
                links=[
                    LinkRecord(
                        kind=KIND_VIRTUAL,
                        link_id="10.0.0.2",
                        link_data=None,
                        metric=30,
                    )
                ],
            ),
        ]
    )
    edge = next(
        e
        for e in _parser()._build(lsdb)["edges"]
        if (e["source"], e["target"]) == ("10.0.0.1", "10.0.0.2")
    )
    assert edge["area"] == "0.0.0.0"
    assert edge["metric"] == 10
    parallels = {p["area"]: p for p in edge["parallel_links"]}
    assert parallels["0.0.0.1"]["metric"] == 20
    assert parallels["0.0.0.1"]["link_type"] == "point-to-point"
    assert parallels["0.0.0.1"]["interface_address"] == "10.1.12.1"
    assert parallels["0.0.0.2"]["metric"] == 30
    assert parallels["0.0.0.2"]["link_type"] == "virtual-link"


def test_single_seed_and_multi_seed_canonicalize_integer_area_ids() -> None:
    from src.vendors.base import ExternalLsa, NetworkLsa

    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0",
                links=[
                    LinkRecord(
                        kind=KIND_TRANSIT,
                        link_id="10.1.0.1",
                        metric=10,
                        link_data="10.1.0.1",
                    ),
                    LinkRecord(
                        kind=KIND_STUB,
                        link_id="10.99.0.0",
                        metric=5,
                        link_data="255.255.255.0",
                    ),
                ],
            ),
            RouterLsa(
                router_id="10.0.0.2",
                area="0",
                links=[
                    LinkRecord(
                        kind=KIND_TRANSIT,
                        link_id="10.1.0.1",
                        metric=10,
                        link_data="10.1.0.2",
                    ),
                ],
            ),
        ],
        network_lsas=[
            NetworkLsa(
                address="10.1.0.1",
                dr="10.0.0.1",
                area="0",
                mask="255.255.255.0",
                attached=["10.0.0.1", "10.0.0.2"],
            )
        ],
        nssa_lsas=[
            ExternalLsa(
                adv_router="10.0.0.1",
                prefix="192.0.2.0/24",
                metric=10,
                metric_type="N2",
                area="1",
            )
        ],
    )
    topo = OSPFParser.build_topology(lsdb)
    assert topo["metadata"]["areas"] == ["0.0.0.0"]
    assert all(n["areas"] == ["0.0.0.0"] for n in topo["nodes"])
    assert all(e["area"] == "0.0.0.0" for e in topo["edges"])
    r1 = next(n for n in topo["nodes"] if n["id"] == "10.0.0.1")
    assert all(p["area"] == "0.0.0.0" for p in r1["prefixes"])
    assert r1["externals"][0]["area"] == "0.0.0.1"
    # Input LSDB must not be mutated
    assert lsdb.router_lsas[0].area == "0"
    assert lsdb.nssa_lsas[0].area == "1"


def test_vendor_adapters_canonicalize_numeric_area_ids() -> None:
    from pathlib import Path

    from src.vendors.cisco_style import CiscoStyleTextAdapter
    from src.vendors.genie_cisco import GenieCiscoAdapter
    from src.vendors.huawei import HuaweiAdapter

    samples = Path(__file__).resolve().parent.parent / "samples"
    ios_router = (samples / "cisco_ios" / "router_lsdb.txt").read_text(encoding="utf-8")
    ios_network = (samples / "cisco_ios" / "network_lsdb.txt").read_text(
        encoding="utf-8"
    )
    ios_lsdb = CiscoStyleTextAdapter("Cisco IOS").parse(ios_router, ios_network, None)
    assert ios_lsdb.router_lsas
    assert all(lsa.area == "0.0.0.0" for lsa in ios_lsdb.router_lsas)
    assert all(lsa.area == "0.0.0.0" for lsa in ios_lsdb.network_lsas)

    hw_router = (
        (samples / "huawei" / "router_lsdb.txt")
        .read_text(encoding="utf-8")
        .replace("Area: 0.0.0.0", "Area: 0")
    )
    hw_network = (
        (samples / "huawei" / "network_lsdb.txt")
        .read_text(encoding="utf-8")
        .replace("Area: 0.0.0.0", "Area: 0")
    )
    hw_lsdb = HuaweiAdapter().parse(hw_router, hw_network, None)
    assert hw_lsdb.router_lsas
    assert all(lsa.area == "0.0.0.0" for lsa in hw_lsdb.router_lsas)
    assert all(lsa.area == "0.0.0.0" for lsa in hw_lsdb.network_lsas)

    genie_adapter = GenieCiscoAdapter.__new__(GenieCiscoAdapter)
    genie_data = {
        "vrf": {
            "default": {
                "address_family": {
                    "ipv4": {
                        "instance": {
                            "1": {
                                "areas": {
                                    "0": {
                                        "database": {
                                            "lsa_types": {
                                                1: {
                                                    "lsas": {
                                                        "10.0.0.1 10.0.0.1": {
                                                            "lsa_id": "10.0.0.1",
                                                            "adv_router": "10.0.0.1",
                                                            "ospfv2": {
                                                                "header": {},
                                                                "body": {
                                                                    "router": {
                                                                        "links": {}
                                                                    }
                                                                },
                                                            },
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    genie_lsdb = genie_adapter.from_genie(genie_data, {}, None)
    assert genie_lsdb.router_lsas[0].area == "0.0.0.0"


def test_build_topology_skips_malformed_empty_or_none_lsa_ids() -> None:
    from src.vendors.base import NetworkLsa

    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(router_id="", area="0.0.0.0", links=[]),
            RouterLsa(router_id="None", area="0.0.0.0", links=[]),
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[
                    LinkRecord(kind=KIND_TRANSIT, link_id="", metric=10),
                    LinkRecord(kind=KIND_P2P, link_id="None", metric=10),
                ],
            ),
        ],
        network_lsas=[
            NetworkLsa(
                address="",
                dr="10.0.0.1",
                area="0.0.0.0",
                mask="255.255.255.0",
                attached=["", "None", "10.0.0.1"],
            )
        ],
    )
    topo = OSPFParser.build_topology(lsdb)
    node_ids = {n["id"] for n in topo["nodes"]}
    assert node_ids == {"10.0.0.1"}


def test_abr_stale_lsa_in_one_area_is_not_masked_by_fresh_lsa_in_another():
    from src.vendors.base import Lsdb, RouterLsa

    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(router_id="10.0.0.1", area="0.0.0.0", age=120, links=[]),
            RouterLsa(router_id="10.0.0.1", area="0.0.0.1", age=2800, links=[]),
        ]
    )
    topo = OSPFParser.build_topology(lsdb, stale_age=2400, maxage_age=3500)
    node = next(n for n in topo["nodes"] if n["id"] == "10.0.0.1")
    assert node["lsa_age"] == 2800
    assert node.get("stale") is True
    assert "10.0.0.1" in topo["metadata"]["stale_nodes"]
