"""Unit tests for passive OSPF sidecar connection diagnostics (--doctor-passive)."""

from __future__ import annotations

import socket
import struct

import main
from src.realtime.doctor import (
    check_dbd_mtu,
    check_gre_conntrack,
    check_iptables_rules,
    run_passive_doctor,
)


def _ospf_dbd_frame(router_id: str, interface_mtu: int) -> bytes:
    # 20-byte IPv4 header (proto=89 OSPF) + 24-byte OSPF header (type=2 DBD) + 8-byte DBD body
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        52,
        1,
        0,
        64,
        89,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton("10.0.0.2"),
    )
    ospf_hdr = struct.pack(
        "!BBH4s4sHHQ",
        2,  # OSPFv2
        2,  # DBD
        32,
        socket.inet_aton(router_id),
        socket.inet_aton("0.0.0.0"),
        0,
        0,
        0,
    )
    dbd_body = struct.pack("!HBBI", interface_mtu, 0x02, 0x07, 1)
    return ip_hdr + ospf_hdr + dbd_body


def test_doctor_detects_mtu_mismatch_from_ospf_dbd_bytes() -> None:
    frame = _ospf_dbd_frame("10.0.0.1", interface_mtu=1400)
    res = check_dbd_mtu(local_mtu=1500, dbd_packet=frame)
    assert res["ok"] is False
    assert "1400" in res["detail"] and "1500" in res["detail"]
    assert "mtu" in res["remediation"].lower()

    ok_res = check_dbd_mtu(local_mtu=1400, dbd_packet=frame)
    assert ok_res["ok"] is True


def test_doctor_detects_stale_gre_conntrack_and_missing_iptables_rules() -> None:
    conntrack_out = "gre 47 29 src=192.0.2.1 dst=192.0.2.2 [UNREPLIED]\n"
    ct = check_gre_conntrack(conntrack_out, peer_ip="192.0.2.2")
    assert ct["ok"] is False
    assert "conntrack" in ct["remediation"]

    iptables_out = "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"
    ipt = check_iptables_rules(iptables_out, iface="gre1")
    assert ipt["ok"] is False
    assert "47" in ipt["remediation"] or "gre1" in ipt["remediation"]


def test_doctor_macvlan_mode_skips_gre_conntrack_and_iptables_checks(capsys) -> None:
    checks = run_passive_doctor(
        mode="macvlan",
        iface="eth1",
        peer_ip="192.0.2.2",
        local_mtu=1500,
    )
    names = [c["check"] for c in checks]
    assert "gre_conntrack" not in names
    assert "iptables_gre" not in names

    code = main.main(
        ["--doctor-passive", "--passive-mode", "macvlan", "--iface", "eth1"]
    )
    assert code == main.EXIT_OK
    out = capsys.readouterr().out
    assert "macvlan" in out.lower()


def test_doctor_rejects_drop_reject_and_partial_iptables_rules() -> None:
    cases = [
        "*filter\n-A INPUT -p gre -j DROP\n-A INPUT -i gre1 -p ospf -j DROP\nCOMMIT\n",
        "*filter\n-A INPUT -p 47 -j REJECT\n-A INPUT -i gre1 -p 89 -j ACCEPT\nCOMMIT\n",
        "*filter\n-A INPUT -p 47 -j ACCEPT\nCOMMIT\n",
        "*filter\n# -A INPUT -p gre -j ACCEPT -p ospf\nCOMMIT\n",
        "*filter\n-A INPUT -p gre -j DROP\n-A INPUT -p gre -j ACCEPT\n-A INPUT -i gre1 -p ospf -j ACCEPT\nCOMMIT\n",
    ]
    for rules in cases:
        res = check_iptables_rules(rules, iface="gre1")
        assert res["ok"] is False, f"expected failure for:\n{rules}"

    good = (
        "*filter\n"
        ":INPUT DROP [0:0]\n"
        "-A INPUT -p 47 -j ACCEPT\n"
        "-A INPUT -i gre1 -p 89 -j ACCEPT\n"
        "COMMIT\n"
    )
    assert check_iptables_rules(good, iface="gre1")["ok"] is True


def test_doctor_reports_failure_when_conntrack_or_iptables_command_fails(
    monkeypatch,
) -> None:
    assert check_gre_conntrack(None)["ok"] is False
    assert check_iptables_rules(None, iface="gre1")["ok"] is False

    import shutil

    monkeypatch.setattr(shutil, "which", lambda _cmd: None)
    checks = {c["check"]: c for c in run_passive_doctor(mode="gre", iface="gre1")}
    assert checks["gre_conntrack"]["ok"] is False
    assert checks["iptables_gre"]["ok"] is False


def _ospf_dbd_with_src(
    src_ip: str, interface_mtu: int, *, ihl_words: int = 5, ospf_ver: int = 2
) -> bytes:
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl_words,
        0,
        20 + 24 + 8,
        1,
        0,
        64,
        89,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton("10.0.0.2"),
    )
    ospf_hdr = struct.pack(
        "!BBH4s4sHHQ",
        ospf_ver,
        2,
        32,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton("0.0.0.0"),
        0,
        0,
        0,
    )
    dbd_body = struct.pack("!HBBI", interface_mtu, 0x02, 0x07, 1)
    return ip_hdr + ospf_hdr + dbd_body


def test_doctor_parses_gre_with_cks_options_and_raw_ipv4_8_0_src_ip() -> None:
    # Raw IPv4 packet whose source IP starts with 8.0.64.1 (bytes 12..14 == 0x08 0x00, byte 14 == 0x40).
    raw_8_0 = _ospf_dbd_with_src("8.0.64.1", interface_mtu=1400)
    res_raw = check_dbd_mtu(local_mtu=1500, dbd_packet=raw_8_0)
    assert res_raw["ok"] is False
    assert "1400" in res_raw["detail"] and "1500" in res_raw["detail"]

    # GRE packet with C (0x8000) + K (0x2000) + S (0x1000) flags -> 16-byte GRE header.
    inner = _ospf_dbd_with_src("10.0.0.1", interface_mtu=1400)
    gre_hdr = struct.pack("!HHIII", 0xB000, 0x0800, 0, 0x12345678, 42)
    outer = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(gre_hdr) + len(inner),
        1,
        0,
        64,
        47,
        0,
        socket.inet_aton("192.0.2.1"),
        socket.inet_aton("192.0.2.2"),
    )
    gre_pkt = outer + gre_hdr + inner
    assert check_dbd_mtu(local_mtu=1400, dbd_packet=gre_pkt)["ok"] is True
    mismatch = check_dbd_mtu(local_mtu=1500, dbd_packet=gre_pkt)
    assert mismatch["ok"] is False and "1400" in mismatch["detail"]

    # Bad IHL (< 20 bytes) and non-OSPFv2 version must be rejected.
    bad_ihl = _ospf_dbd_with_src("10.0.0.1", interface_mtu=1400, ihl_words=4)
    assert check_dbd_mtu(local_mtu=1400, dbd_packet=bad_ihl)["ok"] is False
    ospfv3 = _ospf_dbd_with_src("10.0.0.1", interface_mtu=1400, ospf_ver=3)
    assert check_dbd_mtu(local_mtu=1400, dbd_packet=ospfv3)["ok"] is False
