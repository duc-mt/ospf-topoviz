"""Lightweight UDP Syslog / OSPF event listener that triggers debounced fast SSH polls."""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import re
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from src import parse_bool

logger = logging.getLogger("ospf_tracker.realtime.syslog")


@dataclass(frozen=True)
class SyslogTriggerConfig:
    """Settings under ``realtime.syslog_trigger`` in settings.yaml."""

    enabled: bool = False
    bind: str = "127.0.0.1"
    port: int = 5514
    debounce_seconds: float = 2.0
    cooldown_seconds: float = 10.0
    allowed_sources: tuple[str, ...] = ()

    @classmethod
    def from_settings(cls, section: dict[str, Any] | None) -> SyslogTriggerConfig:
        section = section or {}
        raw_sources = section.get("allowed_sources") or ()
        if isinstance(raw_sources, str):
            candidates = [s.strip() for s in raw_sources.split(",") if s.strip()]
        elif isinstance(raw_sources, (list, tuple, set)):
            candidates = [str(s).strip() for s in raw_sources if str(s).strip()]
        else:
            raise ValueError("syslog_trigger.allowed_sources must be a list of CIDRs")
        validated: list[str] = []
        for entry in candidates:
            ipaddress.ip_network(entry, strict=False)
            validated.append(entry)
        return cls(
            enabled=parse_bool(section.get("enabled"), False),
            bind=str(section.get("bind") or "127.0.0.1"),
            port=int(section.get("port", 5514)),
            debounce_seconds=max(0.0, float(section.get("debounce_seconds", 2.0))),
            cooldown_seconds=max(0.0, float(section.get("cooldown_seconds", 10.0))),
            allowed_sources=tuple(validated),
        )


class OspfSyslogMatcher:
    """Multi-vendor regex classifier matching OSPF adjacency, interface, and LSA syslogs."""

    _PATTERNS = (
        re.compile(
            r"%(?:ROUTING-)?OSPF(?:v3)?-\d+-(?:ADJCHG|ERRRCV|NBR|IF)", re.IGNORECASE
        ),
        re.compile(
            r"\bospfd(?:\[[^\]]+\])?:.*(?:nsm_change_state|Neighbor|Interface|LSA)",
            re.IGNORECASE,
        ),
        re.compile(r"\bRPD_OSPF_(?:NBRUP|NBRDOWN|IFSTATE|LSA)", re.IGNORECASE),
        re.compile(r"\bOSPF/\d+/(?:NBR_CHG|IF_CHG|LSA)", re.IGNORECASE),
    )

    def matches(self, line: str) -> bool:
        """True if ``line`` looks like a relevant OSPF control-plane syslog event."""
        text = str(line or "")
        return any(p.search(text) for p in self._PATTERNS)


class SyslogTriggerServer:
    """UDP listener in a daemon thread that coalesces syslog bursts into fast polls."""

    def __init__(
        self,
        config: SyslogTriggerConfig,
        trigger_callback: Callable[[str], Any],
        matcher: OspfSyslogMatcher | None = None,
    ) -> None:
        self.config = config
        self.trigger_callback = trigger_callback
        self.matcher = matcher or OspfSyslogMatcher()
        self._allowed_networks = tuple(
            ipaddress.ip_network(src, strict=False) for src in config.allowed_sources
        )
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_ev = threading.Event()
        self._lock = threading.Lock()
        self._timer: threading.Timer | None = None
        self._last_trigger = 0.0

    def is_source_allowed(self, source_ip: str | None) -> bool:
        """True if ``source_ip`` matches ``config.allowed_sources`` (or no allowlist is set)."""
        if not self._allowed_networks:
            return True
        if not source_ip:
            return False
        clean = source_ip.strip().split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(clean)
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return any(
            addr.version == net.version and addr in net
            for net in self._allowed_networks
        )

    @property
    def server_port(self) -> int:
        """Bound UDP port (useful when ``config.port == 0``)."""
        if self._sock is None:
            return self.config.port
        return int(self._sock.getsockname()[1])

    def start(self) -> None:
        """Bind UDP socket and begin serving in a background daemon thread."""
        if self._sock is not None:
            return
        bind_clean = self.config.bind.strip().split("%", 1)[0]
        try:
            bind_addr = ipaddress.ip_address(bind_clean)
            bind_is_loopback = bind_addr.is_loopback
            is_v6 = bind_addr.version == 6
        except ValueError:
            bind_is_loopback = self.config.bind.strip().lower() == "localhost"
            is_v6 = False
        if not self._allowed_networks and not bind_is_loopback:
            logger.warning(
                "Syslog trigger bound to non-loopback address %s without allowed_sources CIDR allowlist",
                self.config.bind,
            )
        sock = socket.socket(
            socket.AF_INET6 if is_v6 else socket.AF_INET, socket.SOCK_DGRAM
        )
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.config.bind, self.config.port))
        sock.settimeout(0.5)
        self._sock = sock
        self._stop_ev.clear()
        self._thread = threading.Thread(
            target=self._serve, name="syslog-trigger", daemon=True
        )
        self._thread.start()
        logger.info(
            "Listening for OSPF syslog triggers on %s:%s/udp",
            self.config.bind,
            self.server_port,
        )

    def stop(self) -> None:
        """Stop UDP listener and cancel any pending debounce timer."""
        self._stop_ev.set()
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _serve(self) -> None:
        while not self._stop_ev.is_set() and self._sock is not None:
            try:
                data, addr = self._sock.recvfrom(8192)
            except TimeoutError:
                continue
            except OSError:
                break
            source_ip = addr[0] if addr else ""
            if not self.is_source_allowed(source_ip):
                logger.debug(
                    "Dropped syslog packet from untrusted source %s", source_ip
                )
                continue
            text = data.decode("utf-8", errors="replace")
            self.handle_message(text, source_ip=source_ip)

    def handle_message(self, text: str, *, source_ip: str | None = None) -> bool:
        """Inspect one syslog line; schedule a debounced trigger if allowed and matching an OSPF event."""
        if source_ip is not None and not self.is_source_allowed(source_ip):
            return False
        if not self.matcher.matches(text):
            return False
        with self._lock:
            if self._stop_ev.is_set():
                return False
            if self._timer is not None:
                return True  # already debouncing or deferred until cooldown expires
            now = time.monotonic()
            delay = self.config.debounce_seconds
            if self._last_trigger:
                remaining = self.config.cooldown_seconds - (now - self._last_trigger)
                if remaining > 0:
                    delay = max(self.config.debounce_seconds, remaining)
            timer = threading.Timer(delay, self._fire)
            timer.daemon = True
            self._timer = timer
            timer.start()
        return True

    def _fire(self) -> None:
        with self._lock:
            self._timer = None
            if self._stop_ev.is_set():
                return
            now = time.monotonic()
            if (
                self._last_trigger
                and (
                    remaining := self.config.cooldown_seconds
                    - (now - self._last_trigger)
                )
                > 0
            ):
                timer = threading.Timer(remaining, self._fire)
                timer.daemon = True
                self._timer = timer
                timer.start()
                return
            self._last_trigger = now
        try:
            self.trigger_callback("syslog")
        except Exception:
            logger.exception("Syslog fast-poll trigger callback failed")
