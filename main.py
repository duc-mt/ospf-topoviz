#!/usr/bin/env python3
"""
==============================================================================
Module Name:   main.py
Description:   Source module main.py.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-10
Version:       1.0.0
License:       MIT
==============================================================================
Usage:         python3 main.py [options]
Notes:         Requires Python 3.11+
==============================================================================
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import re
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from src import TrackerError, __version__
from src.correlation import trace_prefix
from src.config import (
    SEED_MODES,
    ConfigError,
    ServerOptions,
    load_settings,
    maxage_lsa_age,
    parse_process_id,
    parse_seed_hosts,
    stale_lsa_age,
)
from src.graph_engine import (
    GraphEngine,
    GuardConfig,
    HistoryConfig,
    TopologyDiff,
    parse_area_id,
)
from src.notifier import TelegramConfig, TelegramNotifier
from src.parser import (
    DEFAULT_MAXAGE_IGNORE_AGE,
    DEFAULT_STALE_AGE,
    OSPFParser,
    merge_lsdbs,
)
from src.poller import (
    FilePoller,
    MultiDevicePoller,
    PollBusyError,
    PollerError,
    PollLock,
    PollResult,
    RawLSDB,
    SeedResult,
)
from src.vendors import supported_device_types
from src.vendors.base import Lsdb, SourceDetail
from src.visualizer import TopologyVisualizer, VisualOptions
from src.report import (
    render_diff_table,
    render_neighbor_findings_table,
    render_quality_table,
    render_rib_check_table,
    render_route_findings_table,
    render_seed_table,
    render_summary_banner,
    render_topology_summary_table,
    render_trace,
)


def _get_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


BASE_DIR = _get_base_dir()
DEFAULT_CONFIG = (
    Path("config/settings.yaml")
    if Path("config/settings.yaml").exists()
    else (
        Path("settings.yaml")
        if Path("settings.yaml").exists()
        else BASE_DIR / "config" / "settings.yaml"
    )
)
DATA_DIR = Path("data") if Path("data").exists() else BASE_DIR / "data"
OUTPUT_IMAGE = Path("output/topology.png")
OUTPUT_HTML = Path("output/topology.html")

EXIT_OK, EXIT_ERROR, EXIT_UNEXPECTED, EXIT_SUSPECT, EXIT_FINDINGS = 0, 1, 2, 3, 4

logger = logging.getLogger("ospf_tracker")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Track OSPF topology changes from the LSDB of one or more seed routers."
    )
    ap.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
        help="settings file (default: %(default)s)",
    )
    ap.add_argument(
        "--device-type",
        metavar="TYPE",
        help=f"Netmiko device type, overrides the settings file ({', '.join(supported_device_types())})",
    )
    ap.add_argument(
        "--mode",
        choices=SEED_MODES,
        help="multi-seed mode, overrides seeds.mode: 'merge' polls every seed and combines their LSDBs, "
        "'fallback' uses the first seed (by priority) that answers",
    )
    ap.add_argument(
        "--seeds",
        metavar="HOST[,HOST...]",
        help="poll only these seed routers, in this priority order (overrides the list in the settings file; "
        "a host not listed there reuses the shared/legacy credentials)",
    )
    ap.add_argument(
        "--trace",
        metavar="IP|PREFIX",
        help="after the run, show how a router reaches this address or prefix: its routing-table entry, then the "
        "LSDB shortest path hop by hop (also drawn in blue on the diagram)",
    )
    ap.add_argument(
        "--trace-from",
        metavar="ROUTER_ID",
        help="router ID to trace from (default: the first polled router that has a routing table)",
    )
    ap.add_argument(
        "--area",
        metavar="AREA_ID",
        help="draw only this OSPF area (0, 1 or 0.0.0.1): its routers and transit networks, with the area "
        "border routers shown as the edge of the view. Only the diagram changes; the baseline, the "
        "history and the explorer page keep the whole network",
    )
    ap.add_argument(
        "--serve",
        action="store_true",
        help="run the embedded web server instead of a single poll: the explorer page, the topology history "
        "(time travel), on-demand SPF traces and POST /api/poll. Settings: the server: block of the "
        "settings file, or OSPF_MONITOR_HOST / OSPF_MONITOR_PORT / OSPF_MONITOR_POLL_INTERVAL",
    )
    ap.add_argument(
        "--port",
        type=int,
        metavar="PORT",
        help="port of the web server (default: 8080, or OSPF_MONITOR_PORT, or server.port in the settings file)",
    )
    ap.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="exit with code 4 when the neighbour / routing-table cross-checks report a critical finding",
    )
    ap.add_argument(
        "--theme",
        choices=("light", "dark"),
        help="colour theme of the static diagram (default: light, or visualization.theme); light draws on white as "
        "before, dark on a dark background with light lines and text. An explicit choice is also the explorer "
        "page's starting theme (the page has its own auto/light/dark switch)",
    )

    ap.add_argument(
        "--replay",
        type=Path,
        metavar="DIR",
        help="read router_lsdb.txt / network_lsdb.txt from DIR instead of connecting to a device; "
        "the vendor is taken from DIR's name when it is a device type (samples/vyos), else from --device-type "
        "or the settings file",
    )
    ap.add_argument(
        "--save-raw",
        type=Path,
        metavar="DIR",
        help="write the raw CLI output to DIR (router_lsdb.txt, network_lsdb.txt, neighbors.txt); replayable with --replay",
    )
    ap.add_argument(
        "--output",
        type=Path,
        default=OUTPUT_IMAGE,
        metavar="PATH",
        help="diagram output path; file extension sets the format (png, svg, pdf, ...) (default: %(default)s)",
    )
    ap.add_argument(
        "--layout",
        default="dot",
        metavar="ENGINE",
        help="Graphviz layout engine — dot, neato, fdp, sfdp, circo, ... (default: %(default)s)",
    )
    ap.add_argument(
        "--accept-changes",
        action="store_true",
        help="commit this run as the new baseline even if flagged as a possible partial LSDB",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="build and diff the topology without saving the new baseline or writing state files",
    )
    ap.add_argument(
        "--init",
        action="store_true",
        help="generate sample settings.yaml in the current directory and exit",
    )
    ap.add_argument(
        "--test-telegram",
        action="store_true",
        help="send a test alert message to Telegram using current configuration and exit",
    )
    ap.add_argument(
        "--show-bgpls-config",
        action="store_true",
        help="print ready-to-paste BGP-LS configuration snippets for IOS-XR, NX-OS, FRR/VyOS, EOS, and Junos and exit",
    )
    ap.add_argument(
        "--bgpls",
        action="store_true",
        help="run the embedded native BGP-LS collector during --serve (when realtime.bgpls is configured)",
    )
    ap.add_argument(
        "--doctor-passive",
        action="store_true",
        help="run passive OSPF listener diagnostics (DBD MTU, GRE conntrack, iptables) and exit",
    )
    ap.add_argument(
        "--passive-mode",
        choices=("gre", "macvlan"),
        default="gre",
        help="passive sidecar link mode for --doctor-passive (default: gre)",
    )
    ap.add_argument(
        "--iface",
        default="gre1",
        help="passive interface name for --doctor-passive (default: gre1)",
    )
    ap.add_argument(
        "--peer",
        default=None,
        help="optional remote peer IP for --doctor-passive",
    )
    ap.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap.parse_args(argv)


def print_summary(
    raw: RawLSDB,
    graph,
    diff: TopologyDiff,
    seeds: list[SeedResult] | None = None,
    trace=None,
) -> None:
    """Print a human-readable change report to the console using modern tables.

    ``raw`` only supplies the source and timestamp lines. ``seeds`` (live runs) adds the Seed Health table
    at the top and the seeds count in the bottom banner; replays pass nothing and look as they always did.
    ``trace`` (a ``correlation.TraceResult``) adds the prefix path lookup above the banner.
    """
    print()
    print("=" * 72)
    print(" OSPF Topology Summary")
    print("=" * 72)
    if seeds:
        print("\n Seed Routers:")
        print(render_seed_table(seeds))
        print()
    print(f" Source    : {raw.source}   ({raw.collected_at})")
    print(
        f" Topology  : {graph.number_of_nodes()} nodes, {graph.number_of_edges()} directed links"
    )

    flushing = graph.graph.get("flushing_lsas") or []
    if flushing:
        names = ", ".join(
            f"{e['type']} {e['id'].removeprefix('net-')} (age {e['age']} s)"
            for e in flushing[:4]
        ) + (f", +{len(flushing) - 4} more" if len(flushing) > 4 else "")
        print(
            f" Ignored   : {len(flushing)} LSA(s) at age {graph.graph.get('maxage_ignore_age')}+ s, "
            f"being flushed from the database: {names}"
        )
    abrs = [n for n, a in graph.nodes(data=True) if a.get("abr")]
    asbrs = [n for n, a in graph.nodes(data=True) if a.get("asbr") or a.get("is_asbr")]
    if abrs or asbrs:
        print(
            f" Roles     : {len(abrs)} ABR ({', '.join(abrs) or '-'}), {len(asbrs)} ASBR ({', '.join(asbrs) or '-'})"
        )
    external, nssa = (
        graph.graph.get("external_lsas") or 0,
        graph.graph.get("nssa_lsas") or 0,
    )
    if external or nssa:
        originators = sum(1 for _n, a in graph.nodes(data=True) if a.get("externals"))
        loose = graph.graph.get("external_unattached") or []
        print(
            f" External  : {external} Type 5 + {nssa} Type 7 LSA(s) from {originators} ASBR(s)"
            + (
                f"; {len(loose)} originator(s) not in the topology: {', '.join(loose)}"
                if loose
                else ""
            )
        )

    # 1. Topology comparison summary table
    print("\n" + render_topology_summary_table(graph, diff))

    # 2. Quality / Adjacency issues table (if any)
    covered = {
        (f["router"], f["subject"])
        for f in diff.findings
        if f["kind"] == "ADJ_NOT_FULL"
    }
    quality_table = render_quality_table(graph, covered)
    if quality_table:
        print("\n Data Quality & Adjacency Issues:")
        print(quality_table)

    # 3. Suspect warning banner
    if diff.suspect_reasons:
        verdict = (
            "baseline NOT updated"
            if not diff.baseline_updated
            else "baseline updated (--accept-changes)"
        )
        print(f"\n !! SUSPECT RUN - possible partial LSDB; {verdict}")
        for reason in diff.suspect_reasons:
            print(f"    - {reason}")
        if not diff.baseline_updated:
            print(
                "    The seed router may have lost an adjacency. Re-run once it has recovered, or use"
            )
            print("    --accept-changes if this change is real.")

    # 4. Topology diff table
    if not diff.baseline_available:
        print(
            "\n First run (or no usable previous state): baseline saved, nothing to compare."
        )
    elif not diff.has_changes:
        print("\n No topology changes detected since the previous run.")
    else:
        diff_table = render_diff_table(diff)
        if diff_table:
            print("\n Detailed Topology Changes:")
            print(diff_table)

    # 5. Cross-checks: neighbour tables and routing tables against the LSDB
    for title, table in (
        (
            "OSPF Routing Table Check (SPF over the LSDB vs the router's own RIB):",
            render_rib_check_table(diff),
        ),
        ("Neighbor Flap / State Mismatch:", render_neighbor_findings_table(diff)),
        ("Routing Blackhole / Suboptimal Routing:", render_route_findings_table(diff)),
    ):
        if table:
            print(f"\n {title}")
            print(table)

    # 6. Prefix path lookup (--trace)
    if trace is not None:
        print("\n Prefix Path Trace:")
        print(render_trace(trace, graph))

    # 7. Bottom summary card
    print("\n" + render_summary_banner(raw, graph, diff, seeds))


def save_raw(raw: RawLSDB, directory: Path) -> None:
    """Keep the raw CLI output so a run can be replayed or attached to a bug report."""
    try:
        directory.mkdir(parents=True, exist_ok=True)
        (directory / FilePoller.ROUTER_FILE).write_text(raw.router, encoding="utf-8")
        (directory / FilePoller.NETWORK_FILE).write_text(raw.network, encoding="utf-8")
        if raw.neighbors:
            (directory / FilePoller.NEIGHBORS_FILE).write_text(
                raw.neighbors, encoding="utf-8"
            )
        if raw.routes:
            (directory / FilePoller.ROUTES_FILE).write_text(
                raw.routes, encoding="utf-8"
            )
        if raw.external:
            (directory / FilePoller.EXTERNAL_FILE).write_text(
                raw.external, encoding="utf-8"
            )
        if raw.nssa:
            (directory / FilePoller.NSSA_FILE).write_text(raw.nssa, encoding="utf-8")
        if raw.opaque_te:
            (directory / FilePoller.OPAQUE_TE_FILE).write_text(
                raw.opaque_te, encoding="utf-8"
            )
    except OSError as exc:
        raise TrackerError(
            f"Could not write raw capture to {directory}: {exc}"
        ) from exc
    logger.info("Raw CLI output saved to %s", directory)


def save_raw_seeds(result: PollResult, directory: Path) -> None:
    """``--save-raw`` for a poll result.

    One configured seed keeps the flat layout (``DIR/router_lsdb.txt``), replayable as before. With several
    seeds each gets its own folder, ``DIR/<host>/``, so every one can be replayed on its own
    (``--replay DIR/<host> --device-type ...``). The layout depends on how many seeds are configured, not
    on how many answered, so it does not change from one run to the next.
    """
    captured = [(s.host, s.raw) for s in result.seeds if s.raw is not None]
    if len(result.seeds) == 1:
        for _host, raw in captured:
            save_raw(raw, directory)
        return
    for host, raw in captured:
        save_raw(raw, directory / re.sub(r"[^A-Za-z0-9_.-]", "_", host))


@dataclass
class SeedIngest:
    """What parsing one seed's raw output yields: its LSDB and (if it printed one) its neighbour table."""

    lsdb: Lsdb
    detail: SourceDetail | None = None


class ParserPool:
    """One ``OSPFParser`` per (platform, OSPF process), created once and shared by the seeds that need it."""

    def __init__(self) -> None:
        self._parsers: dict[tuple[str, str | None], OSPFParser] = {}

    def get(self, device_type: str, process_id: str | None) -> OSPFParser:
        key = (device_type, process_id)
        if key not in self._parsers:
            self._parsers[key] = OSPFParser(
                device_type=device_type, process_id=process_id
            )
        return self._parsers[key]


def make_ingest(parsers: ParserPool):
    """Build the callback that parses one seed's raw output (run by ``MultiDevicePoller`` per seed).

    A ``TrackerError`` from it - e.g. no router LSAs in the output - makes that seed count as failed, so in
    fallback mode the next seed gets its turn.
    """

    def ingest(seed, raw: RawLSDB) -> SeedIngest:
        parser = parsers.get(seed.device_type, seed.process_id)
        lsdb = parser.parse_lsdb(
            raw.router, raw.network, raw.external, raw.nssa, raw.opaque_te
        )
        neighbors = routes = None
        if raw.neighbors.strip():
            try:
                neighbors = parser.parse_neighbors(raw.neighbors)
            except TrackerError as exc:
                logger.warning("%s: neighbour table ignored: %s", seed.host, exc)
        if raw.routes.strip():
            try:
                routes = parser.parse_routes(raw.routes)
            except TrackerError as exc:
                logger.warning("%s: routing table ignored: %s", seed.host, exc)
        detail = None
        if neighbors is not None or routes is not None:
            detail = SourceDetail(
                seed.name,
                lsdb.router_id,
                neighbors or [],
                routes,
                neighbors_known=neighbors is not None,
            )
        return SeedIngest(lsdb, detail)

    return ingest


def detect_replay_device_type(replay_dir: Path) -> str | None:
    """The device type a replay directory is named after, e.g. ``samples/vyos`` -> ``vyos``.

    Only the directory's own name is looked at (case-insensitive, ``.`` and relative paths are resolved
    first), so a vendor name higher up the path can never be picked up by accident.
    """
    known = {t.lower(): t for t in supported_device_types()}
    return known.get(Path(replay_dir).expanduser().resolve().name.lower())


def replay_device_type(args: argparse.Namespace, settings: dict) -> str:
    """Device type that parses a replay, first match wins.

    ``--device-type``; the vendor named by the replay directory; ``seeds.device_type``; the first
    ``seeds.devices`` entry's ``device_type``; the legacy ``device:`` block; ``cisco_ios``.
    """
    if args.device_type:
        return args.device_type
    detected = detect_replay_device_type(args.replay)
    if detected:
        return detected

    def section(value: object) -> dict:
        return value if isinstance(value, dict) else {}

    seeds = section(settings.get("seeds"))
    devices = seeds.get("devices")
    first = section(devices[0]) if isinstance(devices, list) and devices else {}
    legacy = section(settings.get("device"))
    return (
        seeds.get("device_type")
        or first.get("device_type")
        or legacy.get("device_type")
        or "cisco_ios"
    )


def build_poller(args: argparse.Namespace, settings: dict, ingest) -> MultiDevicePoller:
    """Pick the data source. Swap or extend here to add API polling or another vendor."""
    if args.replay:
        if args.mode or args.seeds:
            logger.warning("--mode and --seeds do nothing with --replay; ignored")
        replay = FilePoller(
            args.replay,
            device_type=replay_device_type(args, settings),
            process_id=parse_process_id(settings.get("ospf_process_id")),
        )
        return MultiDevicePoller(
            [replay], mode="fallback", concurrency=1, ingest=ingest
        )
    return MultiDevicePoller.from_settings(
        args.config,
        settings=settings,
        mode=args.mode,
        hosts=parse_seed_hosts(args.seeds) or None,
        device_type=args.device_type,
        ingest=ingest,
    )


def combined_source(result: PollResult) -> RawLSDB:
    """A ``RawLSDB`` that stands for the whole poll in the summary (it only supplies source and time).

    One answering seed: that seed's own capture. Several: their hosts joined, stamped with the latest time.
    """
    answered = [s.raw for s in result.succeeded if s.raw is not None]
    if len(answered) == 1:
        return answered[0]
    return RawLSDB(
        router="",
        network="",
        source=", ".join(r.source for r in answered),
        collected_at=max(r.collected_at for r in answered),
    )


def build_telegram_notifier(settings: dict | None = None) -> TelegramNotifier:
    """Build a TelegramNotifier instance from settings with env overrides."""
    settings = settings or {}
    alerting_cfg = settings.get("alerting") or {}
    telegram_cfg_dict = (
        alerting_cfg.get("telegram") if isinstance(alerting_cfg, dict) else {}
    )
    if not isinstance(telegram_cfg_dict, dict):
        telegram_cfg_dict = {}

    if isinstance(alerting_cfg, dict):
        for key in ("enabled", "min_severity", "cooldown_seconds"):
            if key in alerting_cfg and key not in telegram_cfg_dict:
                telegram_cfg_dict[key] = alerting_cfg[key]

    config = TelegramConfig.from_dict(telegram_cfg_dict)
    return TelegramNotifier(config)


def run(args: argparse.Namespace, notifier: TelegramNotifier | None = None) -> int:
    """Execute the full pipeline once."""
    if args.init:
        target = Path("settings.yaml")
        if target.exists():
            print("[.] settings.yaml already exists, skipping")
            return EXIT_OK
        config_root = (
            Path(sys._MEIPASS) / "config"
            if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS")
            else BASE_DIR / "config"
        )
        sample_path = config_root / "settings.yaml.example"
        if not sample_path.exists():
            sample_path = config_root / "settings.yaml"
        if sample_path.exists():
            target.write_text(sample_path.read_text(encoding="utf-8"), encoding="utf-8")
            print("[+] Created sample settings.yaml")
        else:
            print("[!] Could not locate bundled sample settings.yaml")
            return EXIT_ERROR
        print(
            "\nSample configuration created! Edit settings.yaml with your seed IP, device type, and credentials."
        )
        return EXIT_OK

    if getattr(args, "show_bgpls_config", False):
        from src.realtime.bgpls_collector import render_bgpls_router_configs
        from src.realtime.bgpls_translator import BgplsConfig

        try:
            raw_settings = load_settings(args.config, required=False)
        except (ConfigError, OSError):
            raw_settings = {}
        rt = raw_settings.get("realtime") if isinstance(raw_settings, dict) else {}
        b_cfg = BgplsConfig.from_settings(
            rt.get("bgpls") if isinstance(rt, dict) else None
        )
        print(
            render_bgpls_router_configs(
                local_as=b_cfg.local_as,
                collector_ip=b_cfg.router_id,
            )
        )
        return EXIT_OK

    if getattr(args, "doctor_passive", False):
        from src.realtime.doctor import run_passive_doctor

        checks = run_passive_doctor(
            mode=args.passive_mode,
            iface=args.iface,
            peer_ip=args.peer,
        )
        print(f"Passive OSPF Doctor ({args.passive_mode} mode, iface {args.iface}):")
        all_ok = True
        for c in checks:
            badge = "[PASS]" if c["ok"] else "[WARN]"
            print(f"  {badge} {c['check']}: {c['detail']}")
            if c.get("remediation"):
                print(f"         -> Remediation: {c['remediation']}")
            if not c["ok"]:
                all_ok = False
        return EXIT_OK if all_ok else EXIT_FINDINGS

    if getattr(args, "test_telegram", False):
        try:
            raw_settings = load_settings(args.config, required=False)
        except (ConfigError, OSError):
            raw_settings = {}
        if notifier is None:
            notifier = build_telegram_notifier(raw_settings)
        if not notifier.config.enabled:
            print(
                "[!] Telegram alerting is disabled. Set TELEGRAM_ENABLED=true in .env "
                "or config/settings.yaml."
            )
            return EXIT_ERROR
        if not notifier.config.bot_token or not notifier.config.chat_id:
            print("[!] Telegram bot_token or chat_id is missing.")
            return EXIT_ERROR
        print(
            f"[*] Sending test alert to Telegram chat ID {notifier.config.chat_id} ..."
        )
        success = notifier.send_alert(
            title="Manual Test Alert",
            message="Telegram alerting pipeline test triggered manually via --test-telegram.",
            level="warning",
            metadata={"source": "Manual CLI", "status": "Operational"},
        )
        if success:
            print("[+] Test alert successfully delivered to Telegram!")
            return EXIT_OK
        print(
            "[!] Failed to deliver test alert. Check credentials, chat ID, and network logs."
        )
        return EXIT_ERROR

    if args.serve:
        return serve(args, notifier)

    # One poll at a time: the CLI, a cron job and the web server share data/.poll.lock. A dry run writes no
    # state, so it needs no lock.
    lock = None if args.dry_run else PollLock(DATA_DIR / ".poll.lock")
    if lock is not None and not lock.acquire():
        raise PollBusyError(
            f"Another poll is already running (lock {lock.path}); this run was skipped"
        )
    try:
        return _run_pipeline(args, notifier)
    finally:
        if lock is not None:
            lock.release()


def _run_pipeline(
    args: argparse.Namespace, notifier: TelegramNotifier | None = None
) -> int:
    """Poll, parse, build the graph, report and draw once (``run`` holds the poll lock around this)."""
    area = (
        parse_area_id(args.area) if args.area else None
    )  # fail before any SSH traffic
    if args.trace:
        try:  # fail before any SSH traffic
            ipaddress.ip_network(
                args.trace, strict=False
            ) if "/" in args.trace else ipaddress.ip_address(args.trace)
        except ValueError as exc:
            raise TrackerError(
                f"--trace expects an IP address or a prefix, got {args.trace!r}"
            ) from exc

    try:
        settings = load_settings(args.config, required=not args.replay)
    except Exception:
        if not args.config.exists():
            print(f"Error: configuration file '{args.config}' not found.")
            print(
                "\nTip: Run with '--init' to create a sample settings.yaml template.\n"
            )
            return EXIT_ERROR
        raise

    # Build every stage first so configuration/import problems surface before any SSH traffic.
    parsers = ParserPool()
    poller = build_poller(args, settings, make_ingest(parsers))
    for seed in poller.pollers:
        parsers.get(
            seed.device_type, seed.process_id
        )  # e.g. Genie missing -> fail now, not after polling
    engine = GraphEngine(
        data_dir=DATA_DIR,
        guard=GuardConfig.from_settings(settings.get("guard")),
        history=HistoryConfig.from_settings(settings.get("history")),
    )
    options = VisualOptions.from_settings(settings.get("visualization"))
    if args.theme:
        options = replace(options, theme=args.theme, theme_explicit=True)
    visualizer = TopologyVisualizer(
        output_path=args.output, layout=args.layout, options=options
    )

    result = poller.poll()  # 1. Poll (+ parse each seed's output)
    if args.save_raw:
        save_raw_seeds(result, args.save_raw)
    live = not args.replay
    if not result.succeeded or (
        poller.require_all and poller.mode == "merge" and result.failed
    ):
        if (
            live and len(result.seeds) > 1
        ):  # which seeds failed is the useful part of the answer
            print("\n Seed Routers:\n" + render_seed_table(result.seeds) + "\n")
        if len(result.seeds) == 1:
            raise PollerError(result.seeds[0].error or result.seeds[0].status)
        reason = (
            "No seed router could be polled"
            if not result.succeeded
            else "A seed failed and seeds.require_all is set"
        )
        raise PollerError(f"{reason}: {result.failure_report()}")

    answered = result.succeeded
    scope = ",".join(
        sorted(s.host for s in answered)
    )  # names this network in the explorer's saved layouts
    for seed in answered:
        ingested: SeedIngest = seed.parsed
        seed.lsas = len(ingested.lsdb.router_lsas) + len(ingested.lsdb.network_lsas)
        seed.neighbors = len(ingested.detail.neighbors) if ingested.detail else 0
    lsdbs = [s.parsed.lsdb for s in answered]
    lsdb = merge_lsdbs(lsdbs) if len(lsdbs) > 1 else lsdbs[0]
    details = [s.parsed.detail for s in answered if s.parsed.detail is not None]

    metadata = {
        "device_type": ", ".join(sorted({s.device_type for s in answered})),
        "scope": scope,  # lets the web server name this network when it redraws a past run
    }
    if live:
        metadata["seed_mode"] = result.mode
        metadata["sources"] = [
            {
                "name": s.host,
                "status": "ok"
                if s.ok
                else ("skipped" if s.status == "SKIPPED" else "failed"),
            }
            for s in result.seeds
        ]
    stale_at, ignore_at = (
        stale_lsa_age(settings, DEFAULT_STALE_AGE),
        maxage_lsa_age(settings, DEFAULT_MAXAGE_IGNORE_AGE),
    )
    if ignore_at and stale_at >= ignore_at:
        logger.info(
            "data_quality.stale_lsa_age (%d s) is not below maxage_lsa_age (%d s): LSAs that old are ignored "
            "before they can be called stale",
            stale_at,
            ignore_at,
        )
    parsed = build_parsed_topology(
        lsdb, metadata, details, settings
    )  # 2. Parse / merge
    # In merge mode a seed that did not answer leaves a hole in the picture; in fallback mode it does not.
    partial = [s.host for s in result.failed] if result.mode == "merge" else []
    graph, diff = engine.process(  # 3. Engine
        parsed,
        accept_changes=args.accept_changes,
        dry_run=args.dry_run,
        partial_sources=partial,
        details=details,
    )

    trace = None
    if args.trace:
        try:
            trace = trace_prefix(graph, details, args.trace, args.trace_from)
        except ValueError as exc:
            raise TrackerError(str(exc)) from exc

    print_summary(
        combined_source(result), graph, diff, result.seeds if live else None, trace
    )  # shown even if rendering fails
    if args.dry_run:
        print("\n [DRY RUN] Topology diffed — no state files written.\n")
    elif engine.last_run_id:
        print(f"\n History   : run {engine.last_run_id} recorded")
    # 4. Visualize. --area narrows the diagram only; the state, the history and the explorer page keep it all.
    view_graph, view_diff = graph, diff
    if area:
        view_graph = engine.filter_by_area(graph, area)
        view_diff = engine.filter_diff_by_area(diff, area, view_graph)
        routers = sum(
            1 for _n, a in view_graph.nodes(data=True) if a.get("type") == "router"
        )
        print(
            f"\n Area view : {area} ({routers} router(s), {view_graph.number_of_nodes() - routers} "
            f"network(s) of {graph.number_of_nodes()} nodes; links into other areas are not drawn)"
        )
    visualizer.scope = scope
    if visualizer.interactive:
        image = visualizer.render(view_graph, view_diff, trace=trace)
    else:
        image = (
            visualizer.render(view_graph, view_diff, highlight=trace.edges)
            if trace
            else visualizer.render(view_graph, view_diff)
        )
    print(f"\n Diagram   : {image}")
    if not visualizer.interactive:
        page = TopologyVisualizer(output_path=OUTPUT_HTML, options=visualizer.options)
        page.scope = scope
        print(f" Explorer  : {page.render(graph, diff, trace=trace)}")
    print()

    # 5. Dispatch alerts and event exporters if configured (never on --dry-run)
    if not args.dry_run:
        dispatch_alerts(
            settings,
            diff,
            graph,
            image_path=str(image) if image else None,
            notifier=notifier,
            events=engine.last_events,
        )

    if args.dry_run:
        return (
            EXIT_FINDINGS
            if args.fail_on_findings and diff.critical_findings
            else EXIT_OK
        )
    if not diff.baseline_updated:
        return EXIT_SUSPECT
    return (
        EXIT_FINDINGS if args.fail_on_findings and diff.critical_findings else EXIT_OK
    )


def serve(args: argparse.Namespace, notifier: TelegramNotifier | None = None) -> int:
    """``--serve``: run the embedded web server until interrupted.

    Each poll the server starts (``POST /api/poll``, or every ``server.poll_interval`` seconds) is one
    normal ``run`` with the same options, minus ``--serve``.
    """
    from src.web.server import create_server, run_server

    if args.dry_run or args.trace:
        raise TrackerError(
            "--serve writes state and answers traces itself: it cannot be combined with --dry-run or --trace"
        )
    settings = load_settings(args.config, required=False)
    options = ServerOptions.from_settings(settings, port=args.port)
    poll_args = argparse.Namespace(**{**vars(args), "serve": False})

    def poll_once() -> int:
        return run(poll_args, notifier)

    server = create_server(
        options.host,
        options.port,
        data_dir=DATA_DIR,
        output_html=OUTPUT_HTML,
        options=VisualOptions.from_settings(settings.get("visualization")),
        poll_fn=poll_once,
        poll_interval=options.poll_interval,
    )
    realtime_cfg = (
        settings.get("realtime") if isinstance(settings.get("realtime"), dict) else {}
    )
    syslog_srv = None
    if isinstance(realtime_cfg.get("syslog_trigger"), dict):
        from src.realtime.syslog_trigger import SyslogTriggerConfig, SyslogTriggerServer

        st_cfg = SyslogTriggerConfig.from_settings(realtime_cfg["syslog_trigger"])
        if st_cfg.enabled:
            syslog_srv = SyslogTriggerServer(st_cfg, server.app.coordinator.trigger)
            syslog_srv.start()
    bgpls_collector = None
    bgpls_raw = (
        realtime_cfg.get("bgpls") if isinstance(realtime_cfg.get("bgpls"), dict) else {}
    )
    if getattr(args, "bgpls", False) or (
        isinstance(bgpls_raw, dict) and bgpls_raw.get("enabled")
    ):
        from src.realtime.bgpls_collector import BgpLsCollector
        from src.realtime.bgpls_translator import BgplsConfig

        b_cfg = BgplsConfig.from_settings(bgpls_raw)

        def _on_bgpls_lsdb(lsdb: Lsdb) -> None:
            parsed = build_parsed_topology(lsdb, {"device_type": "bgpls"}, [], settings)
            _g, diff = server.app.engine.process(parsed)
            if diff.baseline_updated and server.app.engine.last_run_id:
                server.app.broker.publish(
                    "topology_updated",
                    {"run_id": server.app.engine.last_run_id, "source": "bgpls"},
                    event_id=server.app.engine.last_run_id,
                )

        bgpls_collector = BgpLsCollector(b_cfg, on_lsdb=_on_bgpls_lsdb)
        bgpls_collector.start()
    shown = "[" + options.host + "]" if ":" in options.host else options.host
    print(
        f"[*] Serving the OSPF topology explorer on http://{shown}:{server.server_port}/"
    )
    if options.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            "[!] The server has no login and can start polls: keep it on a trusted network or behind a proxy."
        )
    try:
        run_server(server)
    finally:
        if bgpls_collector is not None:
            bgpls_collector.stop()
        if syslog_srv is not None:
            syslog_srv.stop()
    return EXIT_OK


def _finding_severity(finding: Any) -> str:
    """Safely extract severity string from finding dict or object."""
    if isinstance(finding, dict):
        return str(finding.get("severity") or "").strip().lower()
    return str(getattr(finding, "severity", "") or "").strip().lower()


def _finding_text(finding: Any) -> str:
    """Safely extract message or title from finding dict or object."""
    if isinstance(finding, dict):
        return str(
            finding.get("message")
            or finding.get("title")
            or finding.get("kind")
            or str(finding)
        )
    return str(
        getattr(finding, "message", None)
        or getattr(finding, "title", None)
        or str(finding)
    )


def dispatch_alerts(
    settings: dict,
    diff: TopologyDiff,
    graph: Any,
    image_path: str | None = None,
    notifier: TelegramNotifier | None = None,
    events: Any = (),
) -> None:
    """Send notifications and event exports to configured channels when changes or findings exist."""
    from src.notifier.dispatcher import NotifierDispatcher

    tg = notifier if notifier is not None else build_telegram_notifier(settings)
    dispatcher = NotifierDispatcher.from_settings(settings, telegram=tg)

    if events and diff.baseline_updated:
        dispatcher.export_events(events)

    if not dispatcher.has_alert_sinks():
        return

    # Determine anomalies & changes
    changes = []
    if diff.added_nodes:
        changes.append(f"Added nodes: {len(diff.added_nodes)}")
    if diff.removed_nodes:
        changes.append(f"Removed nodes: {len(diff.removed_nodes)}")
    if diff.added_edges:
        changes.append(f"Added links: {len(diff.added_edges)}")
    if diff.removed_edges:
        changes.append(f"Removed links: {len(diff.removed_edges)}")
    if diff.changed_metrics:
        changes.append(f"Changed metrics: {len(diff.changed_metrics)}")
    changed_flags = getattr(diff, "changed_node_flags", None) or []
    if changed_flags:
        changes.append(f"Changed flags: {len(changed_flags)}")
    changed_prefixes = getattr(diff, "changed_prefixes", None) or []
    if changed_prefixes:
        changes.append(f"Changed prefixes: {len(changed_prefixes)}")
    changed_te = getattr(diff, "changed_te", None) or []
    if changed_te:
        changes.append(f"Changed TE: {len(changed_te)}")

    findings = diff.findings or []
    critical_findings = [f for f in findings if _finding_severity(f) == "critical"]
    warning_findings = [f for f in findings if _finding_severity(f) == "warning"]
    has_anomalies = bool(critical_findings or warning_findings)

    guard_tripped = bool(diff.suspect_reasons) and not diff.baseline_updated
    # Only send alert if there are actionable anomalies, state diffs, or a guard rejection
    if changes or has_anomalies or guard_tripped:
        level = "critical" if (critical_findings or guard_tripped) else "warning"
        title = (
            "OSPF Topology Anomaly Detected"
            if has_anomalies
            else "OSPF Topology Changed"
        )

        summary_lines = []
        if guard_tripped:
            summary_lines.append("⚠️ Baseline NOT updated (guard threshold tripped)")
        if changes:
            summary_lines.append("Topology diff: " + ", ".join(changes))
        if critical_findings:
            summary_lines.append(f"Critical findings ({len(critical_findings)}):")
            for f in critical_findings[:3]:
                summary_lines.append(f" - {_finding_text(f)}")
        if warning_findings:
            summary_lines.append(f"Warnings ({len(warning_findings)}):")
            for f in warning_findings[:3]:
                summary_lines.append(f" - {_finding_text(f)}")

        message = "\n".join(summary_lines) or title
        metadata = {
            "target": "OSPF Backbone",
            "hint": "Check OSPF TopoViz explorer HTML for complete details.",
        }

        dispatcher.dispatch_alert(
            title=title,
            message=message,
            level=level,
            attachment_path=image_path,
            metadata=metadata,
            events=events,
        )
    else:
        # Topology in sync: dispatch info heartbeat (delivered if min_severity="info")
        if hasattr(graph, "number_of_nodes") and hasattr(graph, "number_of_edges"):
            node_count = graph.number_of_nodes()
            edge_count = graph.number_of_edges()
        elif isinstance(graph, dict):
            node_count = len(graph.get("nodes", []))
            edge_count = len(graph.get("edges", []))
        else:
            node_count = len(getattr(graph, "nodes", []))
            edge_count = len(getattr(graph, "edges", []))
        dispatcher.dispatch_alert(
            title="OSPF Topology In Sync",
            message=(
                f"OSPF topology verified: {node_count} router(s), "
                f"{edge_count} link(s) active. Baseline in sync, 0 anomalies."
            ),
            level="info",
            metadata={
                "target": "OSPF Backbone",
                "hint": "Topology diagram and baseline snapshot updated.",
            },
            events=events,
        )


def build_parsed_topology(
    lsdb: Lsdb, metadata: dict, details: list[SourceDetail], settings: dict
) -> dict:
    """Flatten the (merged) LSDB plus every seed's neighbour table into the standard topology dict."""
    return OSPFParser.build_topology(
        lsdb,
        metadata,
        details,
        stale_age=stale_lsa_age(settings, DEFAULT_STALE_AGE),
        maxage_age=maxage_lsa_age(settings, DEFAULT_MAXAGE_IGNORE_AGE),
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    notifier: TelegramNotifier | None = None
    try:
        try:
            raw_settings = load_settings(args.config, required=False)
            notifier = build_telegram_notifier(raw_settings)
        except (ConfigError, OSError):
            notifier = None

        return run(args, notifier=notifier)
    except (
        PollBusyError
    ) as exc:  # another poll is running: skipping is expected, not an alert
        logger.warning("%s", exc)
        return EXIT_ERROR
    except TrackerError as exc:
        logger.error("%s", exc)
        if notifier and notifier.config.enabled:
            notifier.send_alert(
                title="OSPF Pipeline Aborted",
                message=str(exc),
                level="critical",
                metadata={"hint": "Tracker error encountered during execution."},
            )
        return EXIT_ERROR
    except KeyboardInterrupt:
        logger.error("Interrupted")
        return 130
    except (
        Exception
    ) as exc:  # last-resort guard: log the traceback, return a clean failure code
        logger.exception("Unexpected error")
        if notifier and notifier.config.enabled:
            notifier.send_alert(
                title="OSPF Pipeline Crash",
                message=f"Unexpected fatal error: {exc}",
                level="critical",
                metadata={"hint": "Check stack trace in logs or journalctl."},
            )
        return EXIT_UNEXPECTED


if __name__ == "__main__":
    sys.exit(main())
