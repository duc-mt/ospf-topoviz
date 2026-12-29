"""Pure-Python passive OSPF listener diagnostics (DBD MTU, GRE conntrack, iptables)."""

from __future__ import annotations

import ipaddress
import logging
import shlex
import shutil
import struct
import subprocess
from typing import Any

logger = logging.getLogger("ospf_tracker.realtime.doctor")


def _parse_ipv4_ospf(buf: bytes) -> tuple[int | None, bytes]:
    if len(buf) < 20 or (buf[0] >> 4) != 4:
        return None, b""
    ihl = (buf[0] & 0x0F) * 4
    if ihl < 20 or len(buf) < ihl:
        return None, b""
    (total_len,) = struct.unpack_from("!H", buf, 2)
    if total_len < ihl or total_len > len(buf):
        return None, b""
    proto = buf[9]
    if proto == 47:
        if len(buf) < ihl + 4:
            return None, b""
        flags_ver, gre_proto = struct.unpack_from("!HH", buf, ihl)
        if (flags_ver & 0x0007) != 0 or gre_proto != 0x0800:
            return None, b""
        gre_len = (
            4
            + (4 if flags_ver & 0x8000 else 0)
            + (4 if flags_ver & 0x2000 else 0)
            + (4 if flags_ver & 0x1000 else 0)
        )
        if len(buf) < ihl + gre_len + 20:
            return None, b""
        buf = buf[ihl + gre_len :]
        if (buf[0] >> 4) != 4:
            return None, b""
        ihl = (buf[0] & 0x0F) * 4
        if ihl < 20 or len(buf) < ihl:
            return None, b""
        proto = buf[9]
    if proto != 89 or len(buf) < ihl + 24 or buf[ihl] != 2:
        return None, b""
    ospf_type = buf[ihl + 1]
    return ospf_type, buf[ihl + 24 :]


def _extract_ip_and_ospf(packet: bytes) -> tuple[int | None, bytes]:
    """Return ``(ospf_type, ospf_body_after_24B_hdr)`` from a raw IPv4 or Ethernet frame."""
    if len(packet) < 20:
        return None, b""
    ospf_type, body = _parse_ipv4_ospf(packet)
    if ospf_type is not None:
        return ospf_type, body
    if len(packet) >= 34 and packet[12:14] == b"\x08\x00":
        return _parse_ipv4_ospf(packet[14:])
    return None, b""


def check_dbd_mtu(
    *, local_mtu: int = 1500, dbd_packet: bytes | None = None
) -> dict[str, Any]:
    """Inspect captured OSPF DBD packet Interface MTU against local interface MTU."""
    if not dbd_packet:
        return {
            "check": "ospf_dbd_mtu",
            "ok": True,
            "detail": f"No DBD packet sample supplied; local interface MTU configured as {local_mtu}.",
            "remediation": "",
        }
    ospf_type, body = _extract_ip_and_ospf(dbd_packet)
    if ospf_type != 2 or len(body) < 2:
        return {
            "check": "ospf_dbd_mtu",
            "ok": False,
            "detail": "Captured packet is not a valid OSPFv2 Database Description (Type 2) packet.",
            "remediation": "Verify OSPF protocol 89 traffic is reaching the passive interface.",
        }
    (peer_mtu,) = struct.unpack_from("!H", body, 0)
    if peer_mtu != local_mtu:
        return {
            "check": "ospf_dbd_mtu",
            "ok": False,
            "detail": f"MTU mismatch: peer advertises {peer_mtu}, local interface MTU is {local_mtu}.",
            "remediation": f"Align interface MTU (`ip link set dev <iface> mtu {peer_mtu}`) or enable `ip ospf mtu-ignore`.",
        }
    return {
        "check": "ospf_dbd_mtu",
        "ok": True,
        "detail": f"Peer DBD MTU {peer_mtu} matches local MTU {local_mtu}.",
        "remediation": "",
    }


def check_gre_conntrack(
    conntrack_output: str | None, peer_ip: str | None = None
) -> dict[str, Any]:
    """Detect stale [UNREPLIED] or ASSURED-less GRE conntrack entries blocking return OSPF."""
    if conntrack_output is None:
        return {
            "check": "gre_conntrack",
            "ok": False,
            "detail": "Could not inspect GRE conntrack table (command missing or insufficient privileges).",
            "remediation": "Install `conntrack-tools` and re-run with sudo: `sudo conntrack -L -p gre`.",
        }
    lines = [
        line.strip()
        for line in conntrack_output.splitlines()
        if "gre" in line.lower() and (not peer_ip or peer_ip in line)
    ]
    unreplied = [ln for ln in lines if "[UNREPLIED]" in ln]
    if unreplied:
        target = f"-d {peer_ip}" if peer_ip else "-p gre"
        return {
            "check": "gre_conntrack",
            "ok": False,
            "detail": f"Found {len(unreplied)} stale [UNREPLIED] GRE conntrack state(s).",
            "remediation": f"Flush stale conntrack states: `sudo conntrack -D -p gre {target}`.",
        }
    return {
        "check": "gre_conntrack",
        "ok": True,
        "detail": "No stale UNREPLIED GRE conntrack entries found.",
        "remediation": "",
    }


def _iface_matches(pattern: str, iface: str) -> bool:
    if pattern.endswith("+"):
        return iface.startswith(pattern[:-1])
    return pattern == iface


def _parse_input_rule(
    line: str,
) -> tuple[str | None, bool, str | None, bool, str] | None:
    try:
        tokens = shlex.split(line)
    except ValueError:
        tokens = line.split()
    if len(tokens) < 4 or tokens[0] not in ("-A", "-I") or tokens[1] != "INPUT":
        return None
    proto: str | None = None
    proto_neg = False
    in_iface: str | None = None
    iface_neg = False
    target = ""
    i = 2
    while i < len(tokens):
        neg = False
        if tokens[i] == "!" and i + 1 < len(tokens):
            neg = True
            i += 1
        tok = tokens[i]
        if tok in ("-p", "--protocol") and i + 1 < len(tokens):
            proto = tokens[i + 1].lower()
            proto_neg = neg
            i += 2
            continue
        if tok in ("-i", "--in-interface") and i + 1 < len(tokens):
            in_iface = tokens[i + 1]
            iface_neg = neg
            i += 2
            continue
        if tok in ("-j", "--jump") and i + 1 < len(tokens):
            target = tokens[i + 1].upper()
            i += 2
            continue
        i += 1
    if not target:
        return None
    return proto, proto_neg, in_iface, iface_neg, target


def check_iptables_rules(
    iptables_save_output: str | None, iface: str = "gre1"
) -> dict[str, Any]:
    """Verify host firewall allows GRE (proto 47) and OSPF (proto 89) traffic."""
    if iptables_save_output is None:
        return {
            "check": "iptables_gre",
            "ok": False,
            "detail": "Could not inspect iptables rules (command missing or insufficient privileges).",
            "remediation": "Install `iptables` and re-run with sudo: `sudo iptables-save`.",
        }

    in_filter = not any(
        ln.lstrip().startswith("*") for ln in iptables_save_output.splitlines()
    )
    gre_verdict: str | None = None
    ospf_verdict: str | None = None

    for raw in iptables_save_output.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            in_filter = line == "*filter"
            continue
        if line == "COMMIT":
            in_filter = False
            continue
        if not in_filter or line.startswith(":"):
            continue
        parsed = _parse_input_rule(line)
        if parsed is None:
            continue
        proto, proto_neg, in_iface, iface_neg, target = parsed
        if target not in ("ACCEPT", "DROP", "REJECT"):
            continue

        if in_iface is None:
            iface_ok_for_ospf = True
        else:
            matched = _iface_matches(in_iface, iface)
            iface_ok_for_ospf = (not matched) if iface_neg else matched

        if gre_verdict is None and proto in ("gre", "47") and not proto_neg:
            gre_verdict = target

        if ospf_verdict is None and iface_ok_for_ospf:
            explicit_ospf = proto in ("ospf", "89") and not proto_neg
            iface_wide_rule = (
                in_iface is not None and not iface_neg and proto in (None, "all", "0")
            )
            if explicit_ospf or iface_wide_rule:
                ospf_verdict = target

    if gre_verdict == "ACCEPT" and ospf_verdict == "ACCEPT":
        return {
            "check": "iptables_gre",
            "ok": True,
            "detail": f"iptables INPUT explicitly accepts GRE (47) and OSPF (89) for {iface}.",
            "remediation": "",
        }
    reasons: list[str] = []
    if gre_verdict in ("DROP", "REJECT"):
        reasons.append(f"GRE (47) blocked by {gre_verdict}")
    elif gre_verdict != "ACCEPT":
        reasons.append("no explicit GRE (47) ACCEPT rule")
    if ospf_verdict in ("DROP", "REJECT"):
        reasons.append(f"OSPF (89) on {iface} blocked by {ospf_verdict}")
    elif ospf_verdict != "ACCEPT":
        reasons.append(f"no explicit OSPF (89) ACCEPT rule for {iface}")
    return {
        "check": "iptables_gre",
        "ok": False,
        "detail": f"Firewall check failed for {iface}: {'; '.join(reasons)}.",
        "remediation": f"Allow GRE & OSPF: `sudo iptables -I INPUT -p 47 -j ACCEPT && sudo iptables -I INPUT -i {iface} -p 89 -j ACCEPT`.",
    }


def _safe_cmd(cmd: list[str]) -> str | None:
    exe = shutil.which(cmd[0])
    if exe is None:
        return None
    try:
        return subprocess.check_output(
            cmd, text=True, timeout=5, stderr=subprocess.DEVNULL
        )
    except (OSError, subprocess.SubprocessError):
        return None


def run_passive_doctor(
    *,
    mode: str = "gre",
    iface: str = "gre1",
    peer_ip: str | None = None,
    local_mtu: int = 1500,
    dbd_packet: bytes | None = None,
) -> list[dict[str, Any]]:
    """Run passive OSPF sidecar checks (skips GRE conntrack/iptables checks in ``macvlan`` mode)."""
    if peer_ip:
        ipaddress.ip_address(peer_ip)
    checks: list[dict[str, Any]] = [
        check_dbd_mtu(local_mtu=local_mtu, dbd_packet=dbd_packet)
    ]
    if mode.lower() == "gre":
        checks.append(
            check_gre_conntrack(_safe_cmd(["conntrack", "-L", "-p", "gre"]), peer_ip)
        )
        checks.append(check_iptables_rules(_safe_cmd(["iptables-save"]), iface))
    return checks
