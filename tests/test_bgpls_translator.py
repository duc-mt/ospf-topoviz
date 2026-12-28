"""Unit tests for BGP-LS (RFC 7752 / RFC 9552) to OSPF Lsdb translator."""

from __future__ import annotations

import pytest

from src.realtime.bgpls_translator import (
    NLRI_LINK,
    NLRI_NODE,
    NLRI_PREFIX_IPV4,
    PROTOCOL_DIRECT,
    PROTOCOL_ISIS_L1,
    PROTOCOL_OSPFV2,
    BgpLsState,
    translate_bgpls_update,
)
from src.vendors.base import KIND_P2P, KIND_STUB, KIND_TRANSIT


def test_node_nlri_maps_abr_asbr_and_overload_max_metric() -> None:
    state = BgpLsState()
    state.apply_reach(
        {
            "nlri_type": NLRI_NODE,
            "protocol_id": PROTOCOL_OSPFV2,
            "area": "0.0.0.0",
            "router_id": "10.0.0.1",
        },
        {"node_flags": 0x80 | 0x20 | 0x10},  # Overload + ASBR + ABR (RFC 7752)
    )
    lsdb = state.to_lsdb()
    assert len(lsdb.router_lsas) == 1
    r = lsdb.router_lsas[0]
    assert r.router_id == "10.0.0.1"
    assert r.area == "0.0.0.0"
    assert r.max_metric is True
    assert r.asbr is True
    assert r.abr is True


def test_link_nlri_and_pseudonode_translate_to_p2p_and_transit_network_lsas_with_te_and_srlg() -> (
    None
):
    state = BgpLsState()
    # Two routers and one broadcast DR pseudonode (10.0.0.2, 192.168.1.2)
    state.apply_reach(
        {
            "nlri_type": NLRI_NODE,
            "protocol_id": PROTOCOL_OSPFV2,
            "area": "0.0.0.0",
            "router_id": "10.0.0.1",
        },
        {},
    )
    state.apply_reach(
        {
            "nlri_type": NLRI_NODE,
            "protocol_id": PROTOCOL_OSPFV2,
            "area": "0.0.0.0",
            "router_id": "10.0.0.2",
        },
        {},
    )
    state.apply_reach(
        {
            "nlri_type": NLRI_NODE,
            "protocol_id": PROTOCOL_OSPFV2,
            "area": "0.0.0.0",
            "router_id": "10.0.0.2",
            "pseudonode_ip": "192.168.1.2",
        },
        {},
    )
    # P2P link with TE metric, BW, Admin group, and SRLGs
    state.apply_reach(
        {
            "nlri_type": NLRI_LINK,
            "protocol_id": PROTOCOL_OSPFV2,
            "area": "0.0.0.0",
            "local_router_id": "10.0.0.1",
            "remote_router_id": "10.0.0.2",
            "local_ip": "10.12.0.1",
            "remote_ip": "10.12.0.2",
        },
        {
            "igp_metric": 10,
            "te_metric": 25,
            "max_bw_bps": 1_000_000_000.0,
            "max_reservable_bw_bps": 800_000_000.0,
            "admin_groups": 0x3,
            "srlgs": [100, 200],
        },
    )
    # Links into broadcast pseudonode
    state.apply_reach(
        {
            "nlri_type": NLRI_LINK,
            "protocol_id": PROTOCOL_OSPFV2,
            "area": "0.0.0.0",
            "local_router_id": "10.0.0.1",
            "remote_router_id": "10.0.0.2",
            "remote_pseudonode_ip": "192.168.1.2",
            "local_ip": "192.168.1.1",
        },
        {"igp_metric": 5},
    )
    state.apply_reach(
        {
            "nlri_type": NLRI_LINK,
            "protocol_id": PROTOCOL_OSPFV2,
            "area": "0.0.0.0",
            "local_router_id": "10.0.0.2",
            "remote_router_id": "10.0.0.2",
            "remote_pseudonode_ip": "192.168.1.2",
            "local_ip": "192.168.1.2",
        },
        {"igp_metric": 5},
    )

    lsdb = state.to_lsdb()
    r1 = next(r for r in lsdb.router_lsas if r.router_id == "10.0.0.1")
    kinds = {(lk.kind, lk.link_id, lk.metric) for lk in r1.links}
    assert (KIND_P2P, "10.0.0.2", 10) in kinds
    assert (KIND_TRANSIT, "192.168.1.2", 5) in kinds

    assert len(lsdb.network_lsas) == 1
    net = lsdb.network_lsas[0]
    assert net.address == "192.168.1.2"
    assert net.dr == "10.0.0.2"
    assert sorted(net.attached) == ["10.0.0.1", "10.0.0.2"]

    assert len(lsdb.te_lsas) == 1
    te = lsdb.te_lsas[0]
    assert te.te_metric == 25
    assert te.max_bw_bps == pytest.approx(1_000_000_000.0)
    assert te.admin_groups == 0x3
    assert te.srlgs == [100, 200]


def test_prefix_nlri_translates_stub_and_external_lsas_and_withdrawals_remove_them() -> (
    None
):
    state = BgpLsState()
    stub_nlri = {
        "nlri_type": NLRI_PREFIX_IPV4,
        "protocol_id": PROTOCOL_OSPFV2,
        "area": "0.0.0.0",
        "router_id": "10.0.0.1",
        "prefix": "10.99.0.0/24",
        "ospf_route_type": 1,  # Intra-Area -> stub link
    }
    ext_nlri = {
        "nlri_type": NLRI_PREFIX_IPV4,
        "protocol_id": PROTOCOL_OSPFV2,
        "area": "0.0.0.0",
        "router_id": "10.0.0.1",
        "prefix": "172.16.0.0/16",
        "ospf_route_type": 4,  # External Type 2 -> ExternalLsa E2
    }
    translate_bgpls_update(
        state,
        reach=[(stub_nlri, {"prefix_metric": 10}), (ext_nlri, {"prefix_metric": 50})],
    )
    lsdb1 = state.to_lsdb()
    r1 = lsdb1.router_lsas[0]
    assert any(
        lk.kind == KIND_STUB and lk.link_id == "10.99.0.0" and lk.metric == 10
        for lk in r1.links
    )
    assert len(lsdb1.external_lsas) == 1
    assert lsdb1.external_lsas[0].metric_type == "E2"
    assert lsdb1.external_lsas[0].metric == 50

    translate_bgpls_update(state, unreach=[ext_nlri])
    lsdb2 = state.to_lsdb()
    assert lsdb2.external_lsas == []


def test_non_ospf_protocol_ids_are_ignored_cleanly() -> None:
    state = BgpLsState()
    state.apply_reach(
        {
            "nlri_type": NLRI_NODE,
            "protocol_id": PROTOCOL_ISIS_L1,
            "area": "0.0.0.0",
            "router_id": "10.0.0.1",
        },
        {},
    )
    state.apply_reach(
        {
            "nlri_type": NLRI_NODE,
            "protocol_id": PROTOCOL_DIRECT,
            "area": "0.0.0.0",
            "router_id": "10.0.0.2",
        },
        {},
    )
    lsdb = state.to_lsdb()
    assert lsdb.router_lsas == []


def test_pseudonode_to_router_link_nlri_creates_attachment_not_phantom_p2p() -> None:
    state = BgpLsState()
    state.apply_reach(
        {
            "nlri_type": NLRI_LINK,
            "protocol_id": PROTOCOL_OSPFV2,
            "area": "0.0.0.0",
            "local_router_id": "10.0.0.2",
            "local_pseudonode_ip": "192.168.1.2",
            "remote_router_id": "10.0.0.1",
        },
        {"igp_metric": 0, "te_metric": 10},
    )
    lsdb = state.to_lsdb()
    assert len(lsdb.network_lsas) == 1
    assert lsdb.network_lsas[0].address == "192.168.1.2"
    assert lsdb.network_lsas[0].dr == "10.0.0.2"
    assert "10.0.0.1" in lsdb.network_lsas[0].attached
    assert all(
        not (lk.kind == KIND_P2P and lk.link_id == "10.0.0.1")
        for r in lsdb.router_lsas
        for lk in r.links
    )
    assert lsdb.te_lsas == []


def test_tlv_258_unnumbered_parallel_links_are_distinct() -> None:
    import socket
    import struct

    from src.realtime.bgpls_translator import decode_bgpls_nlris

    def tlv(t: int, v: bytes) -> bytes:
        return struct.pack(">HH", t, len(v)) + v

    def make_link(local_id: int, remote_id: int) -> bytes:
        ldesc = tlv(514, socket.inet_aton("0.0.0.0")) + tlv(
            515, socket.inet_aton("10.0.0.1")
        )
        rdesc = tlv(514, socket.inet_aton("0.0.0.0")) + tlv(
            515, socket.inet_aton("10.0.0.2")
        )
        body = (
            struct.pack(">BQ", PROTOCOL_OSPFV2, 0)
            + tlv(256, ldesc)
            + tlv(257, rdesc)
            + tlv(258, struct.pack(">II", local_id, remote_id))
        )
        return struct.pack(">HH", NLRI_LINK, len(body)) + body

    decoded = decode_bgpls_nlris(make_link(10, 20) + make_link(11, 21))
    assert len(decoded) == 2
    state = BgpLsState()
    for item in decoded:
        state.apply_reach(item, {"igp_metric": 10})
    assert len(state.links) == 2
    lsdb = state.to_lsdb()
    r1 = next(r for r in lsdb.router_lsas if r.router_id == "10.0.0.1")
    assert len(r1.links) == 2
    assert len({lk.link_data for lk in r1.links}) == 2


def test_invalid_tlv_265_prefix_length_and_non_finite_bandwidth_are_rejected() -> None:
    import math
    import socket
    import struct

    from src.realtime.bgpls_translator import decode_bgpls_attr, decode_bgpls_nlris

    def tlv(t: int, v: bytes) -> bytes:
        return struct.pack(">HH", t, len(v)) + v

    ldesc = tlv(514, socket.inet_aton("0.0.0.0")) + tlv(
        515, socket.inet_aton("10.0.0.1")
    )
    bad_prefix_body = (
        struct.pack(">BQ", PROTOCOL_OSPFV2, 0)
        + tlv(256, ldesc)
        + tlv(264, b"\x04")
        + tlv(265, bytes([64]) + b"\xcb\x00\x71\x00\x00\x00\x00\x00")
    )
    bad_prefix_nlri = (
        struct.pack(">HH", NLRI_PREFIX_IPV4, len(bad_prefix_body)) + bad_prefix_body
    )
    decoded = decode_bgpls_nlris(bad_prefix_nlri)
    state = BgpLsState()
    for item in decoded:
        state.apply_reach(item, {"prefix_metric": 20})
    assert state.to_lsdb().external_lsas == []

    bad_attr = (
        tlv(1089, struct.pack(">f", float("nan")))
        + tlv(1090, struct.pack(">f", float("inf")))
        + tlv(1091, struct.pack(">8f", float("nan"), 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0))
    )
    parsed_attr = decode_bgpls_attr(bad_attr)
    assert "max_bw_bps" not in parsed_attr
    assert "max_reservable_bw_bps" not in parsed_attr
    assert "unreserved_bw_bps" not in parsed_attr
    for v in parsed_attr.values():
        if isinstance(v, float):
            assert math.isfinite(v)


def test_per_peer_adj_rib_in_preserves_shared_nlris_on_single_peer_withdraw_or_disconnect() -> (
    None
):
    state = BgpLsState()
    l1 = {
        "nlri_type": NLRI_LINK,
        "protocol_id": PROTOCOL_OSPFV2,
        "area": "0.0.0.0",
        "local_router_id": "10.0.0.1",
        "remote_router_id": "10.0.0.2",
        "local_ip": "10.12.0.1",
        "remote_ip": "10.12.0.2",
    }
    l2 = {
        "nlri_type": NLRI_LINK,
        "protocol_id": PROTOCOL_OSPFV2,
        "area": "0.0.0.0",
        "local_router_id": "10.0.0.1",
        "remote_router_id": "10.0.0.3",
        "local_ip": "10.13.0.1",
        "remote_ip": "10.13.0.3",
    }
    state.apply_reach(l1, {"igp_metric": 10}, peer="A")
    state.apply_reach(l2, {"igp_metric": 20}, peer="A")
    state.apply_reach(l1, {"igp_metric": 10}, peer="B")
    assert len(state.links) == 2

    state.apply_unreach(l1, peer="A")
    assert len(state.links) == 2  # still held via peer B

    state.remove_peer("A")
    assert len(state.links) == 1
    assert next(iter(state.links.values()))["remote_router_id"] == "10.0.0.2"
