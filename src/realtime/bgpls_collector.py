"""Passive RFC 4271 / 4760 / 7752 BGP-LS TCP/179 listener and router config snippet generator."""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import socket
import struct
import threading
import time
from collections.abc import Callable
from typing import Any

from src.realtime.bgpls_translator import (
    BgplsConfig,
    BgpLsState,
    decode_bgpls_attr,
    decode_bgpls_nlris,
)
from src.vendors.base import Lsdb

logger = logging.getLogger("ospf_tracker.realtime.bgpls")

_BGP_MARKER = b"\xff" * 16
MSG_OPEN = 1
MSG_UPDATE = 2
MSG_NOTIFICATION = 3
MSG_KEEPALIVE = 4

AFI_BGPLS = 16388
SAFI_BGPLS = 71

MAX_BGP_MSG_LEN = 4096
MAX_PEERS = 64


def encode_bgp_message(msg_type: int, payload: bytes) -> bytes:
    """Frame a BGP-4 message with the 16-byte marker, length, and type."""
    total_len = 19 + len(payload)
    return _BGP_MARKER + struct.pack(">HB", total_len, msg_type) + payload


def encode_bgp_open(asn: int, hold_time: int, router_id: str) -> bytes:
    """Build a BGP OPEN carrying Multiprotocol Capability (AFI=16388, SAFI=71) & 4-byte ASN."""
    cap_mp = struct.pack(">BBHBB", 1, 4, AFI_BGPLS, 0, SAFI_BGPLS)
    cap_as4 = struct.pack(">BBI", 65, 4, asn)
    caps = cap_mp + cap_as4
    opt_param = struct.pack(">BB", 2, len(caps)) + caps
    asn2 = asn if asn <= 65535 else 23456
    rid_bytes = socket.inet_aton(router_id)
    body = (
        struct.pack(">BHH4sB", 4, asn2, hold_time, rid_bytes, len(opt_param))
        + opt_param
    )
    return encode_bgp_message(MSG_OPEN, body)


def _parse_open(payload: bytes) -> tuple[int, int, int] | None:
    """Parse BGP OPEN into ``(version, peer_as, hold_time)``, decoding 4-byte ASN capability 65."""
    if len(payload) < 10:
        return None
    version, asn2, hold_time, _rid, opt_len = struct.unpack_from(">BHH4sB", payload, 0)
    if 10 + opt_len > len(payload):
        return None
    peer_as = asn2
    opt = payload[10 : 10 + opt_len]
    pos = 0
    while pos + 2 <= len(opt):
        param_type, param_len = opt[pos], opt[pos + 1]
        pos += 2
        if pos + param_len > len(opt):
            return None
        pval = opt[pos : pos + param_len]
        pos += param_len
        if param_type != 2:
            continue
        cpos = 0
        while cpos + 2 <= len(pval):
            cap_code, cap_len = pval[cpos], pval[cpos + 1]
            cpos += 2
            if cpos + cap_len > len(pval):
                return None
            if cap_code == 65 and cap_len == 4:
                peer_as = struct.unpack_from(">I", pval, cpos)[0]
            cpos += cap_len
    return version, peer_as, hold_time


def _parse_path_attributes(
    buf: bytes,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    reach_nlris: list[dict[str, Any]] = []
    unreach_nlris: list[dict[str, Any]] = []
    ls_attrs: dict[str, Any] = {}
    pos = 0
    while pos < len(buf):
        if pos + 2 > len(buf):
            raise ValueError("truncated BGP path attribute header")
        flags = buf[pos]
        code = buf[pos + 1]
        pos += 2
        ext_len = bool(flags & 0x10)
        if ext_len:
            if pos + 2 > len(buf):
                raise ValueError("truncated extended BGP path attribute length")
            length = struct.unpack_from(">H", buf, pos)[0]
            pos += 2
        else:
            if pos + 1 > len(buf):
                raise ValueError("truncated BGP path attribute length")
            length = buf[pos]
            pos += 1
        if pos + length > len(buf):
            raise ValueError("truncated BGP path attribute value")
        val = buf[pos : pos + length]
        pos += length

        if code == 14 and len(val) >= 5:  # MP_REACH_NLRI
            afi, safi, nh_len = struct.unpack_from(">HBB", val, 0)
            nlri_off = 4 + nh_len + 1
            if afi == AFI_BGPLS and safi == SAFI_BGPLS and nlri_off <= len(val):
                reach_nlris.extend(decode_bgpls_nlris(val[nlri_off:]))
        elif code == 15 and len(val) >= 3:  # MP_UNREACH_NLRI
            afi, safi = struct.unpack_from(">HB", val, 0)
            if afi == AFI_BGPLS and safi == SAFI_BGPLS:
                unreach_nlris.extend(decode_bgpls_nlris(val[3:]))
        elif code == 29:  # BGP-LS Path Attribute
            ls_attrs.update(decode_bgpls_attr(val))
    return reach_nlris, unreach_nlris, ls_attrs


def _normalize_ip(text: str) -> str:
    clean = str(text).strip().split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError:
        return clean


class BgpLsCollector:
    """Passive RFC 4271 / 7752 BGP-LS TCP collector with startup baseline settle debouncing."""

    def __init__(
        self,
        config: BgplsConfig,
        on_lsdb: Callable[[Lsdb], Any] | None = None,
    ) -> None:
        self.config = config
        self.on_lsdb = on_lsdb
        self.state = BgpLsState()

        self._srv_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop_ev = threading.Event()
        self._lock = threading.Lock()
        self._timer: threading.Timer | None = None
        self._peer_sockets: set[socket.socket] = set()
        self._peer_threads: set[threading.Thread] = set()
        self._recv_timeout: float = 2.0

    @property
    def server_port(self) -> int:
        if self._srv_sock is None:
            return self.config.listen_port
        return int(self._srv_sock.getsockname()[1])

    def start(self) -> None:
        """Bind listening TCP socket and accept BGP-LS sessions in daemon threads."""
        if self._srv_sock is not None:
            return
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.config.listen_address, self.config.listen_port))
        srv.listen(8)
        srv.settimeout(0.5)
        self._srv_sock = srv
        self._stop_ev.clear()
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="bgpls-accept", daemon=True
        )
        self._accept_thread.start()
        logger.info(
            "Passive BGP-LS listener bound on %s:%s (AS %s)",
            self.config.listen_address,
            self.server_port,
            self.config.local_as,
        )

    def stop(self) -> None:
        """Stop listener socket, close active peer sockets, join peer threads, and cancel pending emit timer."""
        self._stop_ev.set()
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            sockets = list(self._peer_sockets)
            self._peer_sockets.clear()
            threads = list(self._peer_threads)
        for sock in sockets:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()
        if self._srv_sock is not None:
            with contextlib.suppress(OSError):
                self._srv_sock.close()
            self._srv_sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        for t in threads:
            if t is not threading.current_thread():
                t.join(timeout=2.0)

    def schedule_emit(self) -> None:
        """Coalesce rapid initial or burst BGP-LS UPDATEs inside ``settle_seconds`` before emitting."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            delay = self.config.settle_seconds
            if delay <= 0:
                self._timer = None
                lsdb = self.state.to_lsdb()
            else:
                timer = threading.Timer(delay, self._emit_now)
                timer.daemon = True
                self._timer = timer
                timer.start()
                return
        if self.on_lsdb is not None and lsdb.router_lsas:
            self.on_lsdb(lsdb)

    def _emit_now(self) -> None:
        with self._lock:
            self._timer = None
            lsdb = self.state.to_lsdb()
        if self.on_lsdb is not None and lsdb.router_lsas:
            try:
                self.on_lsdb(lsdb)
            except Exception:
                logger.exception("BGP-LS on_lsdb callback failed")

    def _allowed_peer_as(self, peer_ip: str) -> tuple[bool, int | None]:
        """Check configured peer allowlist; default to loopback-only when ``peers`` is empty."""
        norm = _normalize_ip(peer_ip)
        if self.config.peers:
            for entry in self.config.peers:
                raw_addr = (
                    entry.get("address") or entry.get("ip") or entry.get("host") or ""
                )
                if _normalize_ip(str(raw_addr)) != norm:
                    continue
                raw_as = entry.get("remote_as")
                if raw_as is None:
                    raw_as = entry.get("asn")
                if raw_as is None:
                    raw_as = entry.get("peer_as")
                if raw_as is None or str(raw_as).strip() == "":
                    return True, None
                try:
                    return True, int(raw_as)
                except ValueError:
                    return False, None
            logger.warning("Rejecting unauthorized BGP-LS peer %s", peer_ip)
            return False, None
        try:
            if ipaddress.ip_address(norm).is_loopback:
                return True, None
        except ValueError:
            pass
        logger.warning(
            "Rejecting non-loopback BGP-LS peer %s (configure realtime.bgpls.peers)",
            peer_ip,
        )
        return False, None

    def _accept_loop(self) -> None:
        while not self._stop_ev.is_set() and self._srv_sock is not None:
            try:
                conn, addr = self._srv_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            allowed, expected_as = self._allowed_peer_as(addr[0])
            if not allowed:
                with contextlib.suppress(OSError):
                    conn.close()
                continue
            thread = threading.Thread(
                target=self._handle_peer,
                args=(conn, addr, expected_as),
                name=f"bgpls-{addr[0]}:{addr[1]}",
                daemon=True,
            )
            with self._lock:
                if len(self._peer_sockets) >= MAX_PEERS:
                    logger.warning(
                        "Rejecting BGP-LS peer %s: MAX_PEERS (%d) reached",
                        addr[0],
                        MAX_PEERS,
                    )
                    with contextlib.suppress(OSError):
                        conn.close()
                    continue
                self._peer_sockets.add(conn)
                self._peer_threads.add(thread)
            thread.start()

    def _handle_peer(
        self,
        conn: socket.socket,
        addr: tuple[str, int],
        expected_as: int | None = None,
    ) -> None:
        peer_id = f"{addr[0]}:{addr[1]}"
        conn.settimeout(self._recv_timeout)
        rx_buf = bytearray()
        open_received = False
        effective_hold = (
            float(self.config.hold_time) if self.config.hold_time > 0 else 0.0
        )
        keepalive_interval = effective_hold / 3.0 if effective_hold > 0 else 0.0
        last_rx = time.monotonic()
        last_tx = last_rx
        try:
            while not self._stop_ev.is_set():
                if (
                    open_received
                    and keepalive_interval > 0
                    and time.monotonic() - last_tx >= keepalive_interval
                ):
                    conn.sendall(encode_bgp_message(MSG_KEEPALIVE, b""))
                    last_tx = time.monotonic()
                try:
                    chunk = conn.recv(4096)
                except TimeoutError:
                    if (
                        effective_hold > 0
                        and time.monotonic() - last_rx > effective_hold
                    ):
                        logger.warning(
                            "BGP-LS peer %s hold timer expired (%.1fs)",
                            peer_id,
                            effective_hold,
                        )
                        break
                    continue
                if not chunk:
                    break
                last_rx = time.monotonic()
                rx_buf.extend(chunk)

                close_peer = False
                while len(rx_buf) >= 19:
                    if rx_buf[:16] != _BGP_MARKER:
                        close_peer = True
                        break
                    msg_len = struct.unpack_from(">H", rx_buf, 16)[0]
                    msg_type = rx_buf[18]
                    if msg_len < 19 or msg_len > MAX_BGP_MSG_LEN:
                        logger.warning(
                            "BGP-LS peer %s sent invalid message length %d",
                            peer_id,
                            msg_len,
                        )
                        close_peer = True
                        break
                    if len(rx_buf) < msg_len:
                        break
                    payload = bytes(rx_buf[19:msg_len])
                    del rx_buf[:msg_len]

                    if msg_type == MSG_OPEN:
                        parsed = _parse_open(payload)
                        if parsed is None or parsed[0] != 4:
                            conn.sendall(
                                encode_bgp_message(MSG_NOTIFICATION, bytes([2, 1]))
                            )
                            close_peer = True
                            break
                        _ver, peer_as, peer_hold = parsed
                        if expected_as is not None and peer_as != expected_as:
                            logger.warning(
                                "BGP-LS peer %s ASN mismatch: got %d, expected %d",
                                peer_id,
                                peer_as,
                                expected_as,
                            )
                            conn.sendall(
                                encode_bgp_message(MSG_NOTIFICATION, bytes([2, 2]))
                            )
                            close_peer = True
                            break
                        if peer_hold == 0:
                            effective_hold = 0.0
                        elif self.config.hold_time > 0:
                            effective_hold = float(
                                min(self.config.hold_time, peer_hold)
                            )
                        else:
                            effective_hold = float(peer_hold)
                        keepalive_interval = (
                            effective_hold / 3.0 if effective_hold > 0 else 0.0
                        )
                        if keepalive_interval > 0:
                            conn.settimeout(
                                min(
                                    self._recv_timeout,
                                    max(0.05, keepalive_interval / 2.0),
                                )
                            )
                        open_received = True
                        conn.sendall(
                            encode_bgp_open(
                                self.config.local_as,
                                self.config.hold_time,
                                self.config.router_id,
                            )
                        )
                        conn.sendall(encode_bgp_message(MSG_KEEPALIVE, b""))
                        last_tx = time.monotonic()
                    elif msg_type == MSG_KEEPALIVE:
                        conn.sendall(encode_bgp_message(MSG_KEEPALIVE, b""))
                        last_tx = time.monotonic()
                    elif msg_type == MSG_UPDATE:
                        if not open_received:
                            close_peer = True
                            break
                        self._process_update(payload, peer=peer_id)
                    elif msg_type == MSG_NOTIFICATION:
                        logger.warning("BGP-LS peer %s sent NOTIFICATION", peer_id)
                        close_peer = True
                        break
                if close_peer:
                    break
        except OSError:
            pass
        finally:
            with self._lock:
                self._peer_sockets.discard(conn)
                self._peer_threads.discard(threading.current_thread())
                removed = self.state.remove_peer(peer_id)
            with contextlib.suppress(OSError):
                conn.close()
            if removed and not self._stop_ev.is_set():
                self.schedule_emit()

    def _process_update(self, payload: bytes, *, peer: str = "default") -> None:
        if len(payload) < 4:
            return
        withdrawn_len = struct.unpack_from(">H", payload, 0)[0]
        attr_pos = 2 + withdrawn_len
        if attr_pos + 2 > len(payload):
            return
        attrs_len = struct.unpack_from(">H", payload, attr_pos)[0]
        if attr_pos + 2 + attrs_len > len(payload):
            return
        attrs_bytes = payload[attr_pos + 2 : attr_pos + 2 + attrs_len]
        try:
            reach_nlris, unreach_nlris, ls_attrs = _parse_path_attributes(attrs_bytes)
        except ValueError as exc:
            logger.warning("Dropping malformed BGP-LS UPDATE from %s: %s", peer, exc)
            return
        changed = False
        with self._lock:
            for nlri in reach_nlris:
                changed = self.state.apply_reach(nlri, ls_attrs, peer=peer) or changed
            for nlri in unreach_nlris:
                changed = self.state.apply_unreach(nlri, peer=peer) or changed
        if changed:
            self.schedule_emit()


def render_bgpls_router_configs(
    *,
    local_as: int = 65001,
    collector_ip: str = "192.0.2.100",
    peer_as: int | None = None,
) -> str:
    """Return copy-paste BGP-LS distribution configuration snippets for major vendors."""
    pas = peer_as or local_as
    junos_type = "internal" if pas == local_as else "external"
    return f"""# ======================== OSPF TopoViz BGP-LS Configuration ========================
# Collector: {collector_ip} (TCP/179, AFI 16388 / SAFI 71) | AS {local_as}

# --- Cisco IOS-XR ---
router ospf 1
 distribute link-state
!
router bgp {pas}
 neighbor {collector_ip}
  remote-as {local_as}
  address-family link-state link-state
!

# --- Cisco NX-OS ---
feature bgp
router ospf 1
 ! distribute-ls enabled under process if supported
router bgp {pas}
 neighbor {collector_ip} remote-as {local_as}
  address-family link-state
!

# --- VyOS / FRR (ospfd + bgpd) ---
router ospf
 capability opaque
 ospf router-info area 0.0.0.0
 mpls-te on
router bgp {pas}
 neighbor {collector_ip} remote-as {local_as}
 address-family link-state link-state
  neighbor {collector_ip} activate
!

# --- Arista EOS ---
router ospf 1
 traffic-engineering
router bgp {pas}
 neighbor {collector_ip} remote-as {local_as}
 address-family link-state
  neighbor {collector_ip} activate
!

# --- Juniper Junos ---
set protocols ospf traffic-engineering
set protocols bgp group OSPF-TOPOVIZ type {junos_type}
set protocols bgp group OSPF-TOPOVIZ local-as {pas}
set protocols bgp group OSPF-TOPOVIZ family traffic-engineering unicast
set protocols bgp group OSPF-TOPOVIZ neighbor {collector_ip} peer-as {local_as}
"""
