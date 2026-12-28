"""Tests for passive/filter/announcement_filter.c and passive/filter/attach_filter.sh (C2)."""

from __future__ import annotations

import os
import platform
import shutil
import socket
import stat
import struct
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
FILTER_C = REPO_ROOT / "passive" / "filter" / "announcement_filter.c"
ATTACH_SH = REPO_ROOT / "passive" / "filter" / "attach_filter.sh"

TC_ACT_OK = 0
TC_ACT_SHOT = 2


def _ipv4_packet(
    payload: bytes,
    *,
    proto: int = 89,
    frag_off: int = 0,
    ihl_words: int = 5,
) -> bytes:
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl_words,
        0,
        ihl_words * 4 + len(payload),
        0x1234,
        frag_off,
        64,
        proto,
        0,
        socket.inet_aton("192.0.2.1"),
        socket.inet_aton("224.0.0.5"),
    )
    opts = b"\x00" * ((ihl_words - 5) * 4)
    return ip_hdr + opts + payload


def _eth_frame(
    payload: bytes, eth_type: int = 0x0800, vlans: tuple[int, ...] = ()
) -> bytes:
    hdr = b"\x01\x00\x5e\x00\x00\x05" + b"\x02\x00\x00\x00\x00\x01"
    for idx, tpid in enumerate(vlans):
        hdr += struct.pack("!HH", tpid, 100 + idx)
    hdr += struct.pack("!H", eth_type)
    return hdr + payload


def _ospf_hdr(
    msg_type: int,
    *,
    router_id: str = "10.0.0.99",
    version: int = 2,
) -> bytes:
    return struct.pack(
        "!BBH4s4sHH8s",
        version,
        msg_type,
        24,
        socket.inet_aton(router_id),
        socket.inet_aton("0.0.0.0"),
        0,
        0,
        b"\x00" * 8,
    )


def _router_lsa(
    *,
    ls_id: str = "10.0.0.99",
    adv_router: str = "10.0.0.99",
    ls_type: int = 1,
    num_links: int = 0,
) -> bytes:
    lsa_hdr = struct.pack(
        "!HBB4s4sIHH",
        10,
        0x02,
        ls_type,
        socket.inet_aton(ls_id),
        socket.inet_aton(adv_router),
        0x80000001,
        0,
        24 + num_links * 12,
    )
    body = struct.pack("!BBH", 0, 0, num_links)
    for _ in range(num_links):
        body += struct.pack(
            "!4s4sBBH",
            socket.inet_aton("10.0.0.1"),
            socket.inet_aton("10.12.0.1"),
            1,
            0,
            10,
        )
    return lsa_hdr + body


def _ls_update(lsas: list[bytes], *, router_id: str = "10.0.0.99") -> bytes:
    body = struct.pack("!I", len(lsas)) + b"".join(lsas)
    return _ospf_hdr(4, router_id=router_id) + body


def _build_userspace_runner(tmp_path: Path) -> Path:
    """Compile passive/filter/announcement_filter.c verbatim against stub UAPI headers."""
    inc = tmp_path / "stub_inc"
    (inc / "linux").mkdir(parents=True)
    (inc / "bpf").mkdir(parents=True)

    (inc / "linux" / "bpf.h").write_text(
        """
#ifndef _STUB_LINUX_BPF_H
#define _STUB_LINUX_BPF_H
#include <stdint.h>
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef uint16_t __be16;
typedef uint32_t __be32;
struct __sk_buff {
    __u32 len;
    __u32 protocol;
    __u32 data;
    __u32 data_end;
};
#define BPF_FUNC_skb_pull_data 39
#endif
""",
        encoding="utf-8",
    )
    (inc / "linux" / "if_ether.h").write_text(
        """
#ifndef _STUB_LINUX_IF_ETHER_H
#define _STUB_LINUX_IF_ETHER_H
#include <linux/bpf.h>
#define ETH_ALEN 6
#define ETH_P_IP 0x0800
#define ETH_P_ARP 0x0806
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8
struct ethhdr {
    unsigned char h_dest[ETH_ALEN];
    unsigned char h_source[ETH_ALEN];
    __be16 h_proto;
} __attribute__((packed));
#endif
""",
        encoding="utf-8",
    )
    (inc / "linux" / "ip.h").write_text(
        """
#ifndef _STUB_LINUX_IP_H
#define _STUB_LINUX_IP_H
#include <linux/bpf.h>
struct iphdr {
    __u8 ihl:4, version:4;
    __u8 tos;
    __be16 tot_len;
    __be16 id;
    __be16 frag_off;
    __u8 ttl;
    __u8 protocol;
    __u16 check;
    __be32 saddr;
    __be32 daddr;
} __attribute__((packed));
#endif
""",
        encoding="utf-8",
    )
    (inc / "linux" / "pkt_cls.h").write_text(
        """
#ifndef _STUB_LINUX_PKT_CLS_H
#define _STUB_LINUX_PKT_CLS_H
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2
#endif
""",
        encoding="utf-8",
    )
    (inc / "bpf" / "bpf_endian.h").write_text(
        """
#ifndef _STUB_BPF_ENDIAN_H
#define _STUB_BPF_ENDIAN_H
#include <arpa/inet.h>
#define bpf_htons(x) htons(x)
#define bpf_ntohs(x) ntohs(x)
#define bpf_htonl(x) htonl(x)
#define bpf_ntohl(x) ntohl(x)
#endif
""",
        encoding="utf-8",
    )
    (inc / "bpf" / "bpf_helpers.h").write_text(
        """
#ifndef _STUB_BPF_HELPERS_H
#define _STUB_BPF_HELPERS_H
#include <linux/bpf.h>
#define SEC(name)
#ifndef __always_inline
#define __always_inline inline
#endif
int test_skb_pull_data(struct __sk_buff *skb, __u32 len);
static inline int bpf_skb_pull_data(struct __sk_buff *skb, __u32 len) {
    return test_skb_pull_data(skb, len);
}
#endif
""",
        encoding="utf-8",
    )

    runner_c = tmp_path / "runner.c"
    runner_c.write_text(
        """
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <arpa/inet.h>
#include <linux/bpf.h>

static uint8_t *g_buf = NULL;
static uint32_t g_total_len = 0;

int test_skb_pull_data(struct __sk_buff *skb, __u32 len) {
    if (len > g_total_len) {
        return -1;
    }
    uint32_t cur = skb->data_end - skb->data;
    if (len > cur) {
        skb->data_end = skb->data + len;
    }
    return 0;
}

#define FILTER_SRC 1
#include "announcement_filter.c"

int main(int argc, char **argv) {
    if (argc != 5) return 99;
    const char *mode = argv[1];
    uint16_t proto = (uint16_t)strtoul(argv[2], NULL, 0);
    uint32_t linear_len = (uint32_t)strtoul(argv[3], NULL, 0);
    const char *pkt_path = argv[4];

    FILE *f = fopen(pkt_path, "rb");
    if (!f) return 98;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    g_buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (g_buf == MAP_FAILED) return 97;
    if (sz > 0 && fread(g_buf, 1, (size_t)sz, f) != (size_t)sz) return 96;
    fclose(f);

    g_total_len = (uint32_t)sz;
    if (linear_len > g_total_len) linear_len = g_total_len;
    struct __sk_buff skb;
    skb.len = g_total_len;
    skb.protocol = htons(proto);
    skb.data = (uint32_t)(uintptr_t)g_buf;
    skb.data_end = skb.data + linear_len;

    int rc = 95;
    if (strcmp(mode, "l3") == 0) {
        rc = ospf_listen_only_egress_l3(&skb);
    } else if (strcmp(mode, "l2") == 0) {
        rc = ospf_listen_only_egress_l2(&skb);
    } else {
        rc = ospf_listen_only_egress(&skb);
    }
    return rc;
}
""",
        encoding="utf-8",
    )

    binary = tmp_path / "runner"
    res = subprocess.run(
        [
            "gcc",
            "-O2",
            "-Wall",
            "-I",
            str(inc),
            "-I",
            str(FILTER_C.parent),
            str(runner_c),
            "-o",
            str(binary),
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"gcc failed:\n{res.stderr}"
    return binary


def _run_pkt(
    binary: Path,
    tmp_path: Path,
    mode: str,
    proto: int,
    pkt: bytes,
    *,
    linear_len: int | None = None,
) -> int:
    pkt_file = tmp_path / "pkt.bin"
    pkt_file.write_bytes(pkt)
    lin = len(pkt) if linear_len is None else linear_len
    res = subprocess.run([str(binary), mode, hex(proto), str(lin), str(pkt_file)])
    return res.returncode


@pytest.fixture()
def bpf_runner(tmp_path: Path) -> Path:
    if shutil.which("gcc") is None:
        pytest.skip("gcc not installed")
    return _build_userspace_runner(tmp_path)


def test_ebpf_filter_enforces_listen_only_across_l2_vlan_l3_and_edge_cases(
    bpf_runner: Path, tmp_path: Path
) -> None:
    peer_lsa_pkt = _ls_update([_router_lsa(ls_id="10.0.0.2", adv_router="10.0.0.2")])
    nonempty_self_pkt = _ls_update([_router_lsa(num_links=1)])
    empty_self_pkt = _ls_update([_router_lsa(num_links=0)])
    two_lsa_pkt = _ls_update(
        [_router_lsa(), _router_lsa(ls_id="10.0.0.2", adv_router="10.0.0.2")]
    )
    net_lsa_pkt = _ls_update([_router_lsa(ls_type=2)])

    # 1. L3 GRE raw IPv4 (no Ethernet header)
    assert (
        _run_pkt(bpf_runner, tmp_path, "l3", 0x0800, _ipv4_packet(peer_lsa_pkt))
        == TC_ACT_SHOT
    )
    assert (
        _run_pkt(bpf_runner, tmp_path, "l3", 0x0800, _ipv4_packet(empty_self_pkt))
        == TC_ACT_OK
    )
    assert (
        _run_pkt(bpf_runner, tmp_path, "l3", 0x0800, _ipv4_packet(nonempty_self_pkt))
        == TC_ACT_SHOT
    )

    # 2. L2 802.1Q VLAN
    assert (
        _run_pkt(
            bpf_runner,
            tmp_path,
            "l2",
            0x8100,
            _eth_frame(_ipv4_packet(peer_lsa_pkt), vlans=(0x8100,)),
        )
        == TC_ACT_SHOT
    )
    # 3. L2 QinQ (802.1ad + 802.1Q)
    assert (
        _run_pkt(
            bpf_runner,
            tmp_path,
            "l2",
            0x88A8,
            _eth_frame(_ipv4_packet(peer_lsa_pkt), vlans=(0x88A8, 0x8100)),
        )
        == TC_ACT_SHOT
    )
    # 4. Fragmented IPv4 OSPF packet (MF=1 and non-zero offset)
    assert (
        _run_pkt(
            bpf_runner,
            tmp_path,
            "l3",
            0x0800,
            _ipv4_packet(empty_self_pkt, frag_off=0x2000),
        )
        == TC_ACT_SHOT
    )
    assert (
        _run_pkt(
            bpf_runner,
            tmp_path,
            "l3",
            0x0800,
            _ipv4_packet(empty_self_pkt, frag_off=0x0001),
        )
        == TC_ACT_SHOT
    )
    # 5. Non-linear skb (only 14 bytes initially linearized)
    assert (
        _run_pkt(
            bpf_runner,
            tmp_path,
            "l2",
            0x0800,
            _eth_frame(_ipv4_packet(peer_lsa_pkt)),
            linear_len=14,
        )
        == TC_ACT_SHOT
    )
    # 6. Truncated OSPF header (proto=89, only 10 bytes)
    assert (
        _run_pkt(
            bpf_runner, tmp_path, "l3", 0x0800, _ipv4_packet(b"\x02\x04" + b"\x00" * 8)
        )
        == TC_ACT_SHOT
    )
    # 7-10. Self-origination, empty check, >1 LSA, non-Type-1 LSA
    assert (
        _run_pkt(
            bpf_runner, tmp_path, "l2", 0x0800, _eth_frame(_ipv4_packet(peer_lsa_pkt))
        )
        == TC_ACT_SHOT
    )
    assert (
        _run_pkt(
            bpf_runner,
            tmp_path,
            "l2",
            0x0800,
            _eth_frame(_ipv4_packet(nonempty_self_pkt)),
        )
        == TC_ACT_SHOT
    )
    assert (
        _run_pkt(
            bpf_runner, tmp_path, "l2", 0x0800, _eth_frame(_ipv4_packet(empty_self_pkt))
        )
        == TC_ACT_OK
    )
    assert (
        _run_pkt(
            bpf_runner, tmp_path, "l2", 0x0800, _eth_frame(_ipv4_packet(two_lsa_pkt))
        )
        == TC_ACT_SHOT
    )
    assert (
        _run_pkt(
            bpf_runner, tmp_path, "l2", 0x0800, _eth_frame(_ipv4_packet(net_lsa_pkt))
        )
        == TC_ACT_SHOT
    )
    # 11. Hello (1), DBD (2), LSR (3), LSAck (5) allowed on L2, VLAN, L3
    for msg_type in (1, 2, 3, 5):
        pkt = _ipv4_packet(_ospf_hdr(msg_type))
        assert _run_pkt(bpf_runner, tmp_path, "l3", 0x0800, pkt) == TC_ACT_OK
        assert (
            _run_pkt(bpf_runner, tmp_path, "l2", 0x0800, _eth_frame(pkt)) == TC_ACT_OK
        )
        assert (
            _run_pkt(
                bpf_runner, tmp_path, "l2", 0x8100, _eth_frame(pkt, vlans=(0x8100,))
            )
            == TC_ACT_OK
        )
    # 12. Non-OSPF IPv4 (including fragmented TCP) and ARP allowed
    assert (
        _run_pkt(
            bpf_runner,
            tmp_path,
            "l3",
            0x0800,
            _ipv4_packet(b"\x00" * 20, proto=6, frag_off=0x2000),
        )
        == TC_ACT_OK
    )
    assert (
        _run_pkt(
            bpf_runner,
            tmp_path,
            "l2",
            0x0806,
            _eth_frame(b"\x00" * 28, eth_type=0x0806),
        )
        == TC_ACT_OK
    )


def test_ebpf_filter_compiles_with_clang_bpf_target(tmp_path: Path) -> None:
    if shutil.which("clang") is None:
        pytest.skip("clang not installed")
    out_obj = tmp_path / "announcement_filter.o"
    cmd = ["clang", "-O2", "-g", "-target", "bpf", "-Wall", "-Werror"]
    multiarch_inc = Path(f"/usr/include/{platform.machine()}-linux-gnu")
    if multiarch_inc.is_dir():
        cmd += ["-idirafter", str(multiarch_inc)]
    cmd += ["-c", str(FILTER_C), "-o", str(out_obj)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"clang BPF build failed:\n{res.stderr}"
    assert out_obj.exists() and out_obj.stat().st_size > 0


def test_attach_filter_handles_ro_source_and_selects_l2_or_l3_section(
    tmp_path: Path,
) -> None:
    ro_src = tmp_path / "ro_filter"
    ro_src.mkdir()
    shutil.copy2(FILTER_C, ro_src / "announcement_filter.c")
    shutil.copy2(ATTACH_SH, ro_src / "attach_filter.sh")
    os.chmod(ro_src / "attach_filter.sh", 0o755)
    os.chmod(ro_src, stat.S_IRUSR | stat.S_IXUSR)

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    tc_log = tmp_path / "tc.log"
    fake_tc = fake_bin / "tc"
    fake_tc.write_text(
        f"""#!/usr/bin/env bash
echo "$@" >> "{tc_log}"
if [[ "$1 $2" == "filter show" ]]; then
  echo "filter protocol all pref 49152 bpf chain 0 handle 0x1 announcement_filter.o"
fi
exit 0
""",
        encoding="utf-8",
    )
    fake_tc.chmod(0o755)

    sys_net = tmp_path / "sys_net"
    (sys_net / "gre1").mkdir(parents=True)
    (sys_net / "gre1" / "type").write_text("778\n", encoding="utf-8")
    (sys_net / "eth0").mkdir(parents=True)
    (sys_net / "eth0" / "type").write_text("1\n", encoding="utf-8")

    obj_dir = tmp_path / "objs"
    obj_dir.mkdir()
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "SYS_NET_DIR": str(sys_net),
        "OBJ_DIR": str(obj_dir),
    }

    try:
        res_gre = subprocess.run(
            ["bash", str(ro_src / "attach_filter.sh"), "gre1"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert res_gre.returncode == 0, res_gre.stderr
        assert "sec classifier/l3" in tc_log.read_text(encoding="utf-8")

        tc_log.write_text("", encoding="utf-8")
        res_eth = subprocess.run(
            ["bash", str(ro_src / "attach_filter.sh"), "eth0"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert res_eth.returncode == 0, res_eth.stderr
        assert "sec classifier/l2" in tc_log.read_text(encoding="utf-8")
    finally:
        os.chmod(ro_src, 0o755)
