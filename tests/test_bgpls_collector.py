"""Unit tests for native BGP-LS TCP/179 speaker, startup settle window, and router config CLI."""

from __future__ import annotations

import socket
import struct
import threading

import main
from src.realtime.bgpls_collector import (
    BgpLsCollector,
    encode_bgp_message,
    encode_bgp_open,
    render_bgpls_router_configs,
)
from src.realtime.bgpls_translator import BgplsConfig
from src.vendors.base import Lsdb


def _tlv(t: int, v: bytes) -> bytes:
    return struct.pack(">HH", t, len(v)) + v


def _build_bgpls_wire_update() -> bytes:
    # Node NLRI (type 1, len): proto=3 (OSPFv2), id=0, Local Node Desc TLV 256 (Area 0.0.0.0 + Router-ID 10.0.0.1)
    node_desc = _tlv(514, socket.inet_aton("0.0.0.0")) + _tlv(
        515, socket.inet_aton("10.0.0.1")
    )
    node_body = struct.pack(">BQ", 3, 0) + _tlv(256, node_desc)
    node_nlri = struct.pack(">HH", 1, len(node_body)) + node_body

    # Link NLRI (type 2): R1 (10.0.0.1) -> R2 (10.0.0.2)
    r2_desc = _tlv(514, socket.inet_aton("0.0.0.0")) + _tlv(
        515, socket.inet_aton("10.0.0.2")
    )
    link_body = (
        struct.pack(">BQ", 3, 0)
        + _tlv(256, node_desc)
        + _tlv(257, r2_desc)
        + _tlv(259, socket.inet_aton("10.12.0.1"))
        + _tlv(260, socket.inet_aton("10.12.0.2"))
    )
    link_nlri = struct.pack(">HH", 2, len(link_body)) + link_body

    # MP_REACH_NLRI (attr 14, extended-length flag 0x90): AFI=16388, SAFI=71, NH len=4 (192.0.2.1), reserved=0
    mp_reach_val = (
        struct.pack(">HBB4sB", 16388, 71, 4, socket.inet_aton("192.0.2.1"), 0)
        + node_nlri
        + link_nlri
    )
    mp_reach_attr = struct.pack(">BBH", 0x90, 14, len(mp_reach_val)) + mp_reach_val

    # BGP-LS Attribute (attr 29, optional transitive flag 0xC0): IGP Metric TLV 1095 (cost=15) + SRLG TLV 1096 ([100])
    ls_attr_val = _tlv(1095, struct.pack(">H", 15)) + _tlv(1096, struct.pack(">I", 100))
    ls_attr = struct.pack(">BBB", 0xC0, 29, len(ls_attr_val)) + ls_attr_val

    path_attrs = mp_reach_attr + ls_attr
    update_payload = struct.pack(">HH", 0, len(path_attrs)) + path_attrs
    return encode_bgp_message(2, update_payload)


def test_bgpls_wire_open_keepalive_and_mp_reach_update_decodes_and_emits_lsdb() -> None:
    emitted: list[Lsdb] = []
    done = threading.Event()

    def on_lsdb(lsdb: Lsdb) -> None:
        emitted.append(lsdb)
        done.set()

    cfg = BgplsConfig(
        enabled=True,
        listen_address="127.0.0.1",
        listen_port=0,
        local_as=65001,
        router_id="192.0.2.100",
        settle_seconds=0.05,
    )
    collector = BgpLsCollector(cfg, on_lsdb=on_lsdb)
    collector.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", collector.server_port), timeout=3.0
        ) as sock:
            sock.sendall(encode_bgp_open(asn=65002, hold_time=90, router_id="10.0.0.1"))
            hdr = sock.recv(19)
            assert len(hdr) == 19 and hdr[18] == 1  # OPEN
            open_len = struct.unpack(">H", hdr[16:18])[0] - 19
            if open_len > 0:
                sock.recv(open_len)
            sock.sendall(encode_bgp_message(4, b""))  # KEEPALIVE
            sock.sendall(_build_bgpls_wire_update())
            assert done.wait(timeout=3.0)
    finally:
        collector.stop()

    assert len(emitted) >= 1
    lsdb = emitted[-1]
    r1 = next(r for r in lsdb.router_lsas if r.router_id == "10.0.0.1")
    assert any(lk.link_id == "10.0.0.2" and lk.metric == 15 for lk in r1.links)
    assert any(te.srlgs == [100] for te in lsdb.te_lsas)


def test_startup_settle_window_builds_initial_baseline_without_spurious_events() -> (
    None
):
    emitted: list[Lsdb] = []
    done = threading.Event()

    def on_lsdb(lsdb: Lsdb) -> None:
        emitted.append(lsdb)
        done.set()

    collector = BgpLsCollector(
        BgplsConfig(settle_seconds=0.2),
        on_lsdb=on_lsdb,
    )
    # Rapid burst of 5 initial updates during settle window should emit ONE consolidated snapshot
    for rid in ("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"):
        collector.state.apply_reach(
            {"nlri_type": 1, "protocol_id": 3, "area": "0.0.0.0", "router_id": rid},
            {},
        )
        collector.schedule_emit()

    assert len(emitted) == 0  # still settling
    assert done.wait(timeout=2.0)
    collector.stop()
    assert len(emitted) == 1
    assert len(emitted[0].router_lsas) == 5


def test_show_bgpls_config_prints_iosxr_frr_eos_junos_snippets(capsys) -> None:
    code = main.main(["--show-bgpls-config"])
    assert code == main.EXIT_OK
    out = capsys.readouterr().out
    for kw in ("IOS-XR", "NX-OS", "FRR", "Arista EOS", "Junos", "link-state"):
        assert kw in out
    rendered = render_bgpls_router_configs(local_as=65001, collector_ip="192.0.2.100")
    assert "65001" in rendered
    assert "192.0.2.100" in rendered


def test_serve_bgpls_callback_respects_poll_lock_and_dispatches_via_ingest(
    tmp_path, monkeypatch
) -> None:
    import argparse
    import time

    from src.poller import PollLock
    from src.vendors.base import KIND_P2P, LinkRecord, RouterLsa

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    out_html = tmp_path / "topology.html"
    monkeypatch.setattr(main, "DATA_DIR", data_dir)
    monkeypatch.setattr(main, "OUTPUT_HTML", out_html)
    monkeypatch.setattr(
        main,
        "load_settings",
        lambda *_a, **_kw: {
            "realtime": {
                "bgpls": {
                    "enabled": True,
                    "listen_address": "127.0.0.1",
                    "listen_port": 0,
                    "settle_seconds": 0.0,
                }
            }
        },
    )

    captured: dict = {}
    orig_init = BgpLsCollector.__init__

    def spy_init(self, config, on_lsdb=None):
        captured["on_lsdb"] = on_lsdb
        orig_init(self, config, on_lsdb=on_lsdb)

    def fake_run_server(server):
        captured["server"] = server
        server.server_close()

    monkeypatch.setattr(BgpLsCollector, "__init__", spy_init)
    monkeypatch.setattr("src.web.server.run_server", fake_run_server)

    args = argparse.Namespace(
        config=str(tmp_path / "settings.yaml"),
        port=0,
        dry_run=False,
        trace=None,
        serve=True,
        bgpls=True,
    )
    assert main.serve(args) == main.EXIT_OK
    on_lsdb = captured["on_lsdb"]
    lsdb = Lsdb(
        router_lsas=[
            RouterLsa(
                router_id="10.0.0.1",
                area="0.0.0.0",
                links=[LinkRecord(KIND_P2P, "10.0.0.2", 10, link_data="10.12.0.1")],
            ),
            RouterLsa(
                router_id="10.0.0.2",
                area="0.0.0.0",
                links=[LinkRecord(KIND_P2P, "10.0.0.1", 10, link_data="10.12.0.2")],
            ),
        ]
    )

    state_file = data_dir / "current_state.json"
    with PollLock(data_dir / ".poll.lock"):
        worker = threading.Thread(target=on_lsdb, args=(lsdb,))
        worker.start()
        time.sleep(0.25)
        assert not state_file.exists(), (
            "BGP-LS callback bypassed PollLock and wrote current_state.json"
        )

    worker.join(timeout=5.0)
    assert not worker.is_alive()
    assert state_file.exists()
    assert out_html.exists()


def _node_update_wire(router_id: str) -> bytes:
    node_desc = _tlv(514, socket.inet_aton("0.0.0.0")) + _tlv(
        515, socket.inet_aton(router_id)
    )
    node_body = struct.pack(">BQ", 3, 0) + _tlv(256, node_desc)
    node_nlri = struct.pack(">HH", 1, len(node_body)) + node_body
    mp_reach_val = (
        struct.pack(">HBB4sB", 16388, 71, 4, socket.inet_aton("192.0.2.1"), 0)
        + node_nlri
    )
    mp_reach_attr = struct.pack(">BBH", 0x90, 14, len(mp_reach_val)) + mp_reach_val
    update_payload = struct.pack(">HH", 0, len(mp_reach_attr)) + mp_reach_attr
    return encode_bgp_message(2, update_payload)


def test_bgpls_partial_tcp_reads_across_socket_timeout_preserve_framing(
    monkeypatch,
) -> None:
    import time

    orig_settimeout = socket.socket.settimeout

    def fast_timeout(self, value):
        return orig_settimeout(self, 0.05 if value == 2.0 else value)

    monkeypatch.setattr(socket.socket, "settimeout", fast_timeout)

    emitted: list[Lsdb] = []
    done = threading.Event()

    def on_lsdb(lsdb: Lsdb) -> None:
        emitted.append(lsdb)
        done.set()

    cfg = BgplsConfig(
        enabled=True,
        listen_address="127.0.0.1",
        listen_port=0,
        local_as=65001,
        router_id="192.0.2.100",
        settle_seconds=0.05,
        hold_time=5,
    )
    collector = BgpLsCollector(cfg, on_lsdb=on_lsdb)
    collector._recv_timeout = 0.05
    collector.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", collector.server_port), timeout=3.0
        ) as sock:
            sock.sendall(encode_bgp_open(asn=65002, hold_time=5, router_id="10.0.0.1"))
            hdr = sock.recv(19)
            assert len(hdr) == 19 and hdr[18] == 1
            open_len = struct.unpack(">H", hdr[16:18])[0] - 19
            if open_len > 0:
                sock.recv(open_len)

            frame = _build_bgpls_wire_update()
            # Split both header (19B) and payload across recv timeouts
            sock.sendall(frame[:10])
            time.sleep(0.09)
            sock.sendall(frame[10:25])
            time.sleep(0.09)
            sock.sendall(frame[25:])
            assert done.wait(timeout=3.0)
    finally:
        collector.stop()

    assert any(r.router_id == "10.0.0.1" for r in emitted[-1].router_lsas)


def test_bgpls_multi_peer_disconnect_withdraws_only_disconnected_peer_routes() -> None:
    emitted: list[Lsdb] = []
    got_both = threading.Event()
    got_after_drop = threading.Event()

    def on_lsdb(lsdb: Lsdb) -> None:
        emitted.append(lsdb)
        rids = {r.router_id for r in lsdb.router_lsas}
        if rids == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}:
            got_both.set()
        elif got_both.is_set() and rids == {"10.0.0.2", "10.0.0.3"}:
            got_after_drop.set()

    cfg = BgplsConfig(
        enabled=True,
        listen_address="127.0.0.1",
        listen_port=0,
        local_as=65001,
        router_id="192.0.2.100",
        settle_seconds=0.05,
        hold_time=10,
    )
    collector = BgpLsCollector(cfg, on_lsdb=on_lsdb)
    collector.start()
    try:
        p1 = socket.create_connection(("127.0.0.1", collector.server_port), timeout=3.0)
        p2 = socket.create_connection(("127.0.0.1", collector.server_port), timeout=3.0)
        for sock, rid in ((p1, "10.0.0.1"), (p2, "10.0.0.3")):
            sock.sendall(encode_bgp_open(asn=65002, hold_time=10, router_id=rid))
            hdr = sock.recv(19)
            assert len(hdr) == 19 and hdr[18] == 1
            open_len = struct.unpack(">H", hdr[16:18])[0] - 19
            if open_len > 0:
                sock.recv(open_len)

        p1.sendall(_node_update_wire("10.0.0.1"))
        p1.sendall(_node_update_wire("10.0.0.2"))
        p2.sendall(_node_update_wire("10.0.0.2"))
        p2.sendall(_node_update_wire("10.0.0.3"))
        assert got_both.wait(timeout=3.0)

        p1.close()
        assert got_after_drop.wait(timeout=3.0)
        p2.close()
    finally:
        collector.stop()


def test_bgpls_enforces_peer_ip_and_open_asn_allowlist() -> None:
    emitted: list[Lsdb] = []
    cfg_asn = BgplsConfig(
        enabled=True,
        listen_address="127.0.0.1",
        listen_port=0,
        local_as=65001,
        router_id="192.0.2.100",
        settle_seconds=0.05,
        peers=[{"address": "127.0.0.1", "remote_as": 65002}],
    )
    collector = BgpLsCollector(cfg_asn, on_lsdb=emitted.append)
    collector.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", collector.server_port), timeout=3.0
        ) as sock:
            sock.sendall(encode_bgp_open(asn=65999, hold_time=90, router_id="10.0.0.1"))
            hdr = sock.recv(19)
            assert len(hdr) == 19 and hdr[18] == 3  # NOTIFICATION
            sock.sendall(_node_update_wire("10.0.0.99"))
    finally:
        collector.stop()
    assert emitted == []

    cfg_ip = BgplsConfig(
        enabled=True,
        listen_address="127.0.0.1",
        listen_port=0,
        local_as=65001,
        router_id="192.0.2.100",
        settle_seconds=0.05,
        peers=[{"address": "192.0.2.55", "remote_as": 65002}],
    )
    collector2 = BgpLsCollector(cfg_ip, on_lsdb=emitted.append)
    collector2.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", collector2.server_port), timeout=3.0
        ) as sock:
            sock.settimeout(2.0)
            try:
                sock.sendall(
                    encode_bgp_open(asn=65002, hold_time=90, router_id="10.0.0.1")
                )
                data = sock.recv(19)
                assert data == b""
            except (ConnectionResetError, BrokenPipeError):
                pass
    finally:
        collector2.stop()
    assert emitted == []


def test_bgpls_stop_closes_peer_sockets_and_joins_peer_threads() -> None:
    import time

    cfg = BgplsConfig(
        enabled=True,
        listen_address="127.0.0.1",
        listen_port=0,
        local_as=65001,
        router_id="192.0.2.100",
        settle_seconds=0.05,
        hold_time=30,
    )
    collector = BgpLsCollector(cfg)
    collector.start()
    try:
        sock = socket.create_connection(
            ("127.0.0.1", collector.server_port), timeout=3.0
        )
        sock.sendall(encode_bgp_open(asn=65002, hold_time=30, router_id="10.0.0.1"))
        hdr = sock.recv(19)
        assert len(hdr) == 19 and hdr[18] == 1
        time.sleep(0.05)
        collector.stop()
        assert collector._peer_threads == set()
        alive = [
            t
            for t in threading.enumerate()
            if t.name.startswith("bgpls-127.0.0.1:") and t.is_alive()
        ]
        assert alive == []
    finally:
        import contextlib

        with contextlib.suppress(OSError):
            sock.close()
        collector.stop()


def test_bgpls_rejects_truncated_path_attributes_without_mutating_state() -> None:
    import pytest

    from src.realtime.bgpls_collector import _parse_path_attributes

    # Valid MP_REACH_NLRI followed by a truncated BGP-LS attr claiming length 10 with only 2 bytes left
    node_desc = _tlv(514, socket.inet_aton("0.0.0.0")) + _tlv(
        515, socket.inet_aton("10.0.0.55")
    )
    node_body = struct.pack(">BQ", 3, 0) + _tlv(256, node_desc)
    node_nlri = struct.pack(">HH", 1, len(node_body)) + node_body
    mp_reach_val = (
        struct.pack(">HBB4sB", 16388, 71, 4, socket.inet_aton("192.0.2.1"), 0)
        + node_nlri
    )
    mp_reach_attr = struct.pack(">BBH", 0x90, 14, len(mp_reach_val)) + mp_reach_val
    truncated_attr = struct.pack(">BBB", 0xC0, 29, 10) + b"\x00\x01"
    bad_attrs = mp_reach_attr + truncated_attr

    with pytest.raises(ValueError):
        _parse_path_attributes(bad_attrs)

    with pytest.raises(ValueError):
        _parse_path_attributes(mp_reach_attr + b"\xc0")

    collector = BgpLsCollector(BgplsConfig(settle_seconds=0.0))
    payload = struct.pack(">HH", 0, len(bad_attrs)) + bad_attrs
    collector._process_update(payload, peer="test")
    assert collector.state.to_lsdb().router_lsas == []


def test_bgpls_sends_periodic_keepalives_at_hold_time_interval() -> None:
    cfg = BgplsConfig(
        enabled=True,
        listen_address="127.0.0.1",
        listen_port=0,
        local_as=65001,
        router_id="192.0.2.100",
        settle_seconds=0.05,
        hold_time=1,
    )
    collector = BgpLsCollector(cfg)
    collector.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", collector.server_port), timeout=3.0
        ) as sock:
            sock.settimeout(1.5)
            sock.sendall(encode_bgp_open(asn=65002, hold_time=1, router_id="10.0.0.1"))

            def read_msg() -> int:
                hdr = b""
                while len(hdr) < 19:
                    chunk = sock.recv(19 - len(hdr))
                    if not chunk:
                        raise EOFError("socket closed")
                    hdr += chunk
                msg_len = struct.unpack(">H", hdr[16:18])[0]
                rest = msg_len - 19
                while rest > 0:
                    chunk = sock.recv(rest)
                    if not chunk:
                        raise EOFError("socket closed")
                    rest -= len(chunk)
                return hdr[18]

            assert read_msg() == 1  # OPEN
            assert read_msg() == 4  # initial KEEPALIVE
            assert read_msg() == 4  # periodic KEEPALIVE without sending anything
    finally:
        collector.stop()


def test_render_bgpls_junos_uses_external_type_for_ebgp_and_internal_for_ibgp() -> None:
    ebgp = render_bgpls_router_configs(local_as=65001, peer_as=65002)
    assert "type external" in ebgp
    assert "type internal" not in ebgp

    ibgp = render_bgpls_router_configs(local_as=65001, peer_as=65001)
    assert "type internal" in ibgp
    assert "type external" not in ibgp
