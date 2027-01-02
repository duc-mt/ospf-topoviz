"""Unit tests for multi-vendor OSPF UDP syslog matcher and debounced fast-poll trigger."""

from __future__ import annotations

import socket
import threading
import time

from src.realtime.syslog_trigger import (
    OspfSyslogMatcher,
    SyslogTriggerConfig,
    SyslogTriggerServer,
)


def test_matcher_identifies_cisco_frr_junos_and_huawei_ospf_events_and_ignores_noise() -> (
    None
):
    matcher = OspfSyslogMatcher()
    assert matcher.matches(
        "<189> %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/1 from FULL to DOWN"
    )
    assert matcher.matches("<188> %OSPF-4-ERRRCV: Received invalid packet")
    assert matcher.matches(
        "2026-11-21 ospfd[1234]: nsm_change_state(10.0.0.2, Full -> Deleted)"
    )
    assert matcher.matches(
        "RPD_OSPF_NBRDOWN: OSPF neighbor 10.1.1.2 (ge-0/0/0) state changed from Full to Down"
    )
    assert matcher.matches("OSPF/4/NBR_CHG: Neighbor 10.0.0.2 changed state")
    assert not matcher.matches("sshd[221]: Accepted publickey for admin from 10.0.0.50")
    assert not matcher.matches("%SYS-5-CONFIG_I: Configured from console by admin")


def test_syslog_burst_debounces_and_respects_cooldown() -> None:
    triggers: list[str] = []
    ev = threading.Event()

    def on_trigger(reason: str) -> None:
        triggers.append(reason)
        ev.set()

    srv = SyslogTriggerServer(
        SyslogTriggerConfig(
            enabled=True,
            bind="127.0.0.1",
            port=0,
            debounce_seconds=0.15,
            cooldown_seconds=0.5,
        ),
        trigger_callback=on_trigger,
    )
    for _ in range(15):
        srv.handle_message("%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 from FULL to DOWN")
    assert ev.wait(timeout=2.0)
    time.sleep(0.1)
    assert len(triggers) == 1

    # Inside cooldown: immediate second burst should be suppressed cleanly
    srv.handle_message("%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.3 from FULL to DOWN")
    time.sleep(0.25)
    assert len(triggers) == 1


def test_udp_server_triggers_poll_coordinator_on_ospf_syslog() -> None:
    called = threading.Event()
    reasons: list[str] = []

    def cb(reason: str) -> bool:
        reasons.append(reason)
        called.set()
        return True

    srv = SyslogTriggerServer(
        SyslogTriggerConfig(
            enabled=True,
            bind="127.0.0.1",
            port=0,
            debounce_seconds=0.05,
            cooldown_seconds=0.1,
        ),
        trigger_callback=cb,
    )
    srv.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(
                b"unrelated ssh login message",
                ("127.0.0.1", srv.server_port),
            )
            time.sleep(0.05)
            assert not called.is_set()

            sock.sendto(
                b"<189> %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/1 from FULL to DOWN",
                ("127.0.0.1", srv.server_port),
            )
        assert called.wait(timeout=2.0)
        assert reasons == ["syslog"]
    finally:
        srv.stop()


def test_syslog_event_during_cooldown_schedules_deferred_poll() -> None:
    triggers: list[str] = []
    first = threading.Event()
    second = threading.Event()

    def on_trigger(reason: str) -> None:
        triggers.append(reason)
        if len(triggers) == 1:
            first.set()
        elif len(triggers) >= 2:
            second.set()

    srv = SyslogTriggerServer(
        SyslogTriggerConfig(
            enabled=True,
            bind="127.0.0.1",
            port=0,
            debounce_seconds=0.05,
            cooldown_seconds=0.3,
        ),
        trigger_callback=on_trigger,
    )
    try:
        assert srv.handle_message(
            "%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 from FULL to DOWN"
        )
        assert first.wait(timeout=1.5)
        assert len(triggers) == 1

        # Event arrives during cooldown: must be deferred, not dropped permanently.
        assert srv.handle_message(
            "%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.3 from FULL to DOWN"
        )
        time.sleep(0.1)
        assert len(triggers) == 1
        assert second.wait(timeout=1.5)
        assert len(triggers) == 2
    finally:
        srv.stop()


def test_syslog_allowed_sources_cidr_allowlist_filters_untrusted_senders() -> None:
    import pytest

    cfg = SyslogTriggerConfig.from_settings(
        {
            "enabled": "true",
            "allowed_sources": ["192.0.2.0/24", "10.0.0.5"],
        }
    )
    assert cfg.enabled is True
    assert cfg.allowed_sources == ("192.0.2.0/24", "10.0.0.5")

    with pytest.raises(ValueError):
        SyslogTriggerConfig.from_settings(
            {"enabled": True, "allowed_sources": ["not-a-cidr"]}
        )

    fired: list[str] = []
    srv = SyslogTriggerServer(
        SyslogTriggerConfig(
            enabled=True,
            bind="127.0.0.1",
            port=0,
            debounce_seconds=0.05,
            cooldown_seconds=0.05,
            allowed_sources=("192.0.2.0/24", "10.0.0.5"),
        ),
        trigger_callback=fired.append,
    )
    msg = "%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 from FULL to DOWN"
    assert srv.handle_message(msg, source_ip="198.51.100.9") is False
    assert srv.handle_message(msg, source_ip="192.0.2.42") is True
    assert srv.handle_message(msg, source_ip="::ffff:192.0.2.42") is True
    srv.stop()
    assert fired == []

    # Real UDP server drops packets from untrusted 127.0.0.1 when restricted
    blocked_ev = threading.Event()
    srv_block = SyslogTriggerServer(
        SyslogTriggerConfig(
            enabled=True,
            bind="127.0.0.1",
            port=0,
            debounce_seconds=0.05,
            cooldown_seconds=0.05,
            allowed_sources=("192.0.2.0/24",),
        ),
        trigger_callback=lambda _r: blocked_ev.set(),
    )
    srv_block.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(msg.encode("utf-8"), ("127.0.0.1", srv_block.server_port))
        assert not blocked_ev.wait(timeout=0.2)
    finally:
        srv_block.stop()

    allowed_ev = threading.Event()
    srv_allow = SyslogTriggerServer(
        SyslogTriggerConfig(
            enabled=True,
            bind="127.0.0.1",
            port=0,
            debounce_seconds=0.05,
            cooldown_seconds=0.05,
            allowed_sources=("127.0.0.0/8",),
        ),
        trigger_callback=lambda _r: allowed_ev.set(),
    )
    srv_allow.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(msg.encode("utf-8"), ("127.0.0.1", srv_allow.server_port))
        assert allowed_ev.wait(timeout=1.5)
    finally:
        srv_allow.stop()


def test_matcher_handles_ios_xr_and_bracketless_ospfd() -> None:
    matcher = OspfSyslogMatcher()
    assert matcher.matches(
        "RP/0/RP0/CPU0:Jan  1 00:00:01.123 UTC: ospf[1018]: %ROUTING-OSPF-5-ADJCHG : Process 1, Nbr 10.0.0.2 on Gi0/0/0/0 in area 0 from FULL to DOWN"
    )
    assert matcher.matches(
        "%ROUTING-OSPFv3-5-ADJCHG: Process 1, Nbr 10.0.0.2 from FULL to DOWN"
    )
    assert matcher.matches(
        "2026-11-21 router1 ospfd: nsm_change_state(10.0.0.2, Full -> Deleted)"
    )


def test_udp_server_supports_ipv6_bind() -> None:
    import pytest

    try:
        probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            probe.bind(("::1", 0))
        finally:
            probe.close()
    except OSError:
        pytest.skip("IPv6 loopback not available in this environment")

    called = threading.Event()
    srv = SyslogTriggerServer(
        SyslogTriggerConfig(
            enabled=True,
            bind="::1",
            port=0,
            debounce_seconds=0.05,
            cooldown_seconds=0.1,
        ),
        trigger_callback=lambda _r: called.set(),
    )
    srv.start()
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.sendto(
                b"<189> %OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 from FULL to DOWN",
                ("::1", srv.server_port),
            )
        assert called.wait(timeout=2.0)
    finally:
        srv.stop()
