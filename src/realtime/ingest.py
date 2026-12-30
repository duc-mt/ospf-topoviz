"""Authenticated, debounced LSDB push ingestion coordinator."""

from __future__ import annotations

import hmac
import ipaddress
import logging
import os
import threading
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from src.parser import DEFAULT_MAXAGE_IGNORE_AGE, DEFAULT_STALE_AGE, OSPFParser
from src.poller import PollBusyError, PollLock
from src.vendors.base import (
    ExternalLsa,
    LinkRecord,
    Lsdb,
    NeighborRecord,
    NetworkLsa,
    NextHop,
    OSPFRoute,
    RouterLsa,
    SourceDetail,
    TeLinkLsa,
    dotted_area,
)

if TYPE_CHECKING:
    from src.graph_engine import GraphEngine
    from src.web.server import EventBroker

logger = logging.getLogger("ospf_tracker.realtime.ingest")


def _is_loopback(host: str) -> bool:
    clean = host.strip().split("%", 1)[0]
    if not clean:
        return False
    if clean == "localhost":
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _require_list(val: Any, field: str) -> list[Any]:
    if val is None:
        return []
    if not isinstance(val, list):
        raise ValueError(f"{field} must be a list")
    return val


def _opt_int(val: Any, field: str = "value") -> int | None:
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError(f"{field} must be an integer")
    try:
        return int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be an integer: {exc}") from exc


def _req_int(val: Any, field: str) -> int:
    parsed = _opt_int(val, field)
    if parsed is None:
        raise ValueError(f"{field} must be an integer")
    return parsed


def _opt_float(val: Any, field: str = "value") -> float | None:
    if val is None:
        return None
    if isinstance(val, bool):
        raise ValueError(f"{field} must be a number")
    try:
        return float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a number: {exc}") from exc


def _parse_area(val: Any, *, default: str | None) -> str | None:
    if val is None or (isinstance(val, str) and not val.strip()):
        return default
    if isinstance(val, bool) or not isinstance(val, (int, str)):
        raise ValueError("area must be an IPv4 string or integer")
    return dotted_area(str(val))


def lsdb_from_payload(
    payload: dict[str, Any],
) -> tuple[Lsdb, list[SourceDetail], dict[str, Any]]:
    """Validate and convert an HTTP push JSON dictionary into an ``Lsdb`` + ``SourceDetail`` list.

    Raises:
        ValueError: If the payload structure is malformed or contains zero router LSAs.
    """
    if not isinstance(payload, dict):
        raise ValueError("ingest payload must be a JSON object")

    raw_lsdb = payload["lsdb"] if isinstance(payload.get("lsdb"), dict) else payload
    raw_routers = raw_lsdb.get("router_lsas")
    if not isinstance(raw_routers, list) or not raw_routers:
        raise ValueError("lsdb.router_lsas must be a non-empty list")

    router_lsas: list[RouterLsa] = []
    for item in raw_routers:
        if not isinstance(item, dict) or not item.get("router_id"):
            raise ValueError("each router_lsa requires 'router_id' and 'area'")
        area = _parse_area(item.get("area"), default=None)
        if area is None:
            raise ValueError("each router_lsa requires 'router_id' and 'area'")
        links = []
        for lk in _require_list(item.get("links"), "router_lsa.links"):
            if not isinstance(lk, dict) or not lk.get("kind") or not lk.get("link_id"):
                raise ValueError("each link requires 'kind' and 'link_id'")
            links.append(
                LinkRecord(
                    kind=str(lk["kind"]),
                    link_id=str(lk["link_id"]),
                    metric=_opt_int(lk.get("metric"), "link.metric"),
                    link_data=str(lk["link_data"])
                    if lk.get("link_data") is not None
                    else None,
                )
            )
        router_lsas.append(
            RouterLsa(
                router_id=str(item["router_id"]),
                area=area,
                links=links,
                seq=_opt_int(item.get("seq"), "router_lsa.seq"),
                age=_opt_int(item.get("age"), "router_lsa.age"),
                abr=bool(item.get("abr", False)),
                asbr=bool(item.get("asbr", False)),
                max_metric=bool(item.get("max_metric", False)),
            )
        )

    network_lsas: list[NetworkLsa] = []
    for item in _require_list(raw_lsdb.get("network_lsas"), "lsdb.network_lsas"):
        if not isinstance(item, dict) or not item.get("address") or not item.get("dr"):
            raise ValueError("each network_lsa requires 'address' and 'dr'")
        area = _parse_area(item.get("area"), default="0.0.0.0")
        assert area is not None
        attached = [
            str(r) for r in _require_list(item.get("attached"), "network_lsa.attached")
        ]
        network_lsas.append(
            NetworkLsa(
                address=str(item["address"]),
                dr=str(item["dr"]),
                area=area,
                mask=str(item["mask"]) if item.get("mask") is not None else None,
                attached=attached,
                seq=_opt_int(item.get("seq"), "network_lsa.seq"),
                age=_opt_int(item.get("age"), "network_lsa.age"),
            )
        )

    def _ext_list(raw_list: Any, field: str) -> list[ExternalLsa]:
        out: list[ExternalLsa] = []
        for item in _require_list(raw_list, field):
            if (
                not isinstance(item, dict)
                or not item.get("adv_router")
                or not item.get("prefix")
            ):
                raise ValueError(
                    f"each {field} item requires 'adv_router', 'prefix', and 'metric'"
                )
            metric = _req_int(item.get("metric"), f"{field}.metric")
            tag = (
                _opt_int(item.get("tag"), f"{field}.tag")
                if item.get("tag") is not None
                else 0
            )
            assert tag is not None
            out.append(
                ExternalLsa(
                    adv_router=str(item["adv_router"]),
                    prefix=str(item["prefix"]),
                    metric=metric,
                    metric_type=str(item.get("metric_type") or "E2"),
                    forwarding_address=str(item.get("forwarding_address") or "0.0.0.0"),
                    tag=tag,
                    area=_parse_area(item.get("area"), default=None),
                    age=_opt_int(item.get("age"), f"{field}.age"),
                    seq=_opt_int(item.get("seq"), f"{field}.seq"),
                )
            )
        return out

    te_lsas: list[TeLinkLsa] = []
    for item in _require_list(raw_lsdb.get("te_lsas"), "lsdb.te_lsas"):
        if (
            not isinstance(item, dict)
            or not item.get("adv_router")
            or not item.get("link_id")
        ):
            raise ValueError("each te_lsa requires 'adv_router' and 'link_id'")
        area = _parse_area(item.get("area"), default="0.0.0.0")
        assert area is not None
        unres = [
            float(val)
            for x in _require_list(
                item.get("unreserved_bw_bps"), "te_lsa.unreserved_bw_bps"
            )
            if (val := _opt_float(x, "te_lsa.unreserved_bw_bps")) is not None
        ]
        srlgs = sorted(
            {
                _req_int(x, "te_lsa.srlgs")
                for x in _require_list(item.get("srlgs"), "te_lsa.srlgs")
            }
        )
        te_lsas.append(
            TeLinkLsa(
                adv_router=str(item["adv_router"]),
                area=area,
                link_id=str(item["link_id"]),
                local_ip=str(item["local_ip"])
                if item.get("local_ip") is not None
                else None,
                remote_ip=str(item["remote_ip"])
                if item.get("remote_ip") is not None
                else None,
                te_metric=_opt_int(item.get("te_metric"), "te_lsa.te_metric"),
                max_bw_bps=_opt_float(item.get("max_bw_bps"), "te_lsa.max_bw_bps"),
                max_reservable_bw_bps=_opt_float(
                    item.get("max_reservable_bw_bps"), "te_lsa.max_reservable_bw_bps"
                ),
                unreserved_bw_bps=unres,
                admin_groups=_opt_int(item.get("admin_groups"), "te_lsa.admin_groups"),
                srlgs=srlgs,
                age=_opt_int(item.get("age"), "te_lsa.age"),
                seq=_opt_int(item.get("seq"), "te_lsa.seq"),
            )
        )

    ip_version = _req_int(raw_lsdb.get("ip_version", 4), "lsdb.ip_version")
    lsdb = Lsdb(
        router_lsas=router_lsas,
        network_lsas=network_lsas,
        process_ids=[
            str(p) for p in _require_list(raw_lsdb.get("process_ids"), "process_ids")
        ],
        router_id=str(raw_lsdb["router_id"]) if raw_lsdb.get("router_id") else None,
        external_lsas=_ext_list(raw_lsdb.get("external_lsas"), "external_lsas"),
        nssa_lsas=_ext_list(raw_lsdb.get("nssa_lsas"), "nssa_lsas"),
        te_lsas=te_lsas,
        ip_version=ip_version,
    )

    details: list[SourceDetail] = []
    for det in _require_list(payload.get("details"), "details"):
        if not isinstance(det, dict):
            continue
        nbrs: list[NeighborRecord] = []
        for n in _require_list(det.get("neighbors"), "detail.neighbors"):
            if not isinstance(n, dict) or not n.get("router_id"):
                raise ValueError("each neighbor requires 'router_id'")
            nbrs.append(
                NeighborRecord(
                    router_id=str(n["router_id"]),
                    state=str(n.get("state") or "Full"),
                    role=n.get("role"),
                    interface=n.get("interface"),
                    address=n.get("address"),
                    area=_parse_area(n.get("area"), default=None),
                    priority=_opt_int(n.get("priority"), "neighbor.priority"),
                    dead_time=_opt_int(n.get("dead_time"), "neighbor.dead_time"),
                )
            )
        routes = None
        if det.get("routes") is not None:
            routes = []
            for r in _require_list(det.get("routes"), "detail.routes"):
                if (
                    not isinstance(r, dict)
                    or not r.get("prefix")
                    or not r.get("mask")
                    or not r.get("route_type")
                ):
                    raise ValueError(
                        "each route requires 'prefix', 'mask', and 'route_type'"
                    )
                next_hops = []
                for h in _require_list(r.get("next_hops"), "route.next_hops"):
                    if not isinstance(h, dict):
                        raise ValueError("each next_hop must be an object")
                    next_hops.append(
                        NextHop(ip=h.get("ip"), interface=h.get("interface"))
                    )
                routes.append(
                    OSPFRoute(
                        prefix=str(r["prefix"]),
                        mask=str(r["mask"]),
                        route_type=str(r["route_type"]),
                        metric=_opt_int(r.get("metric"), "route.metric"),
                        next_hops=next_hops,
                        active=bool(r.get("active", True)),
                    )
                )
        details.append(
            SourceDetail(
                name=str(det.get("name") or payload.get("source") or "ingest"),
                router_id=det.get("router_id"),
                neighbors=nbrs,
                routes=routes,
                neighbors_known=bool(det.get("neighbors_known", True)),
            )
        )

    meta = {
        "device_type": str(payload.get("source") or "push_ingest"),
        "scope": str(payload.get("scope") or "default"),
    }
    return lsdb, details, meta


class IngestCoordinator:
    """Thread-safe debounced coordinator feeding pushed ``Lsdb`` snapshots through GraphEngine."""

    def __init__(
        self,
        data_dir: Any,
        engine: GraphEngine,
        broker: EventBroker | None = None,
        *,
        token: str | None = None,
        token_env: str = "OSPF_MONITOR_INGEST_TOKEN",
        debounce_seconds: float = 0.0,
        dispatcher: Any = None,
        stale_age: int = DEFAULT_STALE_AGE,
        maxage_age: int = DEFAULT_MAXAGE_IGNORE_AGE,
        on_render: Callable[[Any, Any], Any] | None = None,
        lock_timeout: float = 5.0,
        retry_delay: float = 1.0,
        max_busy_retries: int = 30,
    ) -> None:
        self.data_dir = data_dir
        self.engine = engine
        self.broker = broker
        self._explicit_token = token
        self._token_env = token_env
        self.debounce_seconds = max(0.0, float(debounce_seconds))
        self.dispatcher = dispatcher
        self.stale_age = stale_age
        self.maxage_age = maxage_age
        self.on_render = on_render
        self.lock_timeout = max(0.0, float(lock_timeout))
        self.retry_delay = max(0.01, float(retry_delay))
        self.max_busy_retries = max(0, int(max_busy_retries))

        self._lock = threading.Lock()
        self._pending: tuple[Lsdb, list[SourceDetail], dict[str, Any]] | None = None
        self._timer: threading.Timer | None = None
        self._busy_retries = 0
        self._idle = threading.Event()
        self._idle.set()

    def configured_token(self) -> str:
        """Active Bearer token from explicit config or environment."""
        if self._explicit_token is not None:
            return self._explicit_token
        return str(os.environ.get(self._token_env) or "")

    def verify_token(
        self, auth_header: str | None, remote_host: str = "127.0.0.1"
    ) -> bool:
        """Enforce Bearer token auth whenever configured or exposed beyond loopback."""
        expected = self.configured_token()
        if not expected:
            return _is_loopback(remote_host)
        if not auth_header:
            return False
        scheme, _, candidate = auth_header.strip().partition(" ")
        if scheme.lower() != "bearer" or not candidate:
            return False
        return hmac.compare_digest(candidate, expected)

    def submit(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate and process (or debounce) one pushed LSDB payload."""
        lsdb, details, meta = lsdb_from_payload(payload)
        return self.submit_lsdb(lsdb, details, meta)

    def submit_lsdb(
        self,
        lsdb: Lsdb,
        details: list[SourceDetail] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Process (or debounce) a normalized ``Lsdb`` snapshot through the locked ingest pipeline."""
        det_list = list(details or ())
        meta_dict = dict(meta or {"device_type": "push_ingest"})
        if self.debounce_seconds <= 0:
            run_id, ev_count = self._execute(lsdb, det_list, meta_dict)
            return {
                "accepted": True,
                "queued": False,
                "run_id": run_id,
                "events": ev_count,
            }

        with self._lock:
            self._pending = (lsdb, det_list, meta_dict)
            self._busy_retries = 0
            self._idle.clear()
            if self._timer is not None:
                self._timer.cancel()
            timer = threading.Timer(self.debounce_seconds, self._flush_debounced)
            timer.daemon = True
            self._timer = timer
            timer.start()
        return {"accepted": True, "queued": True}

    def wait(self, timeout: float | None = None) -> bool:
        """Block until any scheduled debounced ingest finishes processing."""
        return self._idle.wait(timeout)

    def _flush_debounced(self) -> None:
        with self._lock:
            item = self._pending
            self._pending = None
            self._timer = None
        try:
            if item is not None:
                lsdb, details, meta = item
                self._execute(lsdb, details, meta)
                with self._lock:
                    self._busy_retries = 0
        except PollBusyError:
            with self._lock:
                self._busy_retries += 1
                if item is not None and self._busy_retries <= self.max_busy_retries:
                    if self._pending is None:
                        self._pending = item
                    if self._timer is None:
                        timer = threading.Timer(self.retry_delay, self._flush_debounced)
                        timer.daemon = True
                        self._timer = timer
                        timer.start()
                    return
                logger.warning(
                    "Dropping debounced LSDB ingest after %d busy lock retries",
                    self._busy_retries,
                )
        except Exception:
            logger.exception("Debounced LSDB ingest failed")
        finally:
            with self._lock:
                if self._pending is None and self._timer is None:
                    self._idle.set()

    def _execute(
        self, lsdb: Lsdb, details: list[SourceDetail], meta: dict[str, Any]
    ) -> tuple[str | None, int]:
        lock = PollLock(self.data_dir / ".poll.lock")
        deadline = time.monotonic() + self.lock_timeout
        while not lock.acquire():
            if time.monotonic() >= deadline:
                raise PollBusyError("Another poll holds the lock during ingest")
            time.sleep(0.05)
        try:
            parsed = OSPFParser.build_topology(
                lsdb,
                meta,
                details,
                stale_age=self.stale_age,
                maxage_age=self.maxage_age,
            )
            graph, diff = self.engine.process(parsed, details=details)
            run_id = self.engine.last_run_id
            events = list(self.engine.last_events)
            if diff.baseline_updated and self.on_render is not None:
                try:
                    self.on_render(graph, diff)
                except Exception:
                    logger.exception("Failed to render explorer HTML after ingest")
        finally:
            lock.release()

        # Perform SSE and notification I/O outside PollLock so slow sinks do not stall polls.
        if self.broker is not None and diff.baseline_updated:
            self.broker.publish(
                "topology_updated",
                {
                    "run_id": run_id,
                    "events": len(events),
                    "source": meta.get("device_type", "ingest"),
                },
                event_id=run_id,
            )
        if self.dispatcher is not None:
            from src.notifier.dispatcher import dispatch_topology_alerts

            try:
                dispatch_topology_alerts(
                    self.dispatcher,
                    diff,
                    graph,
                    events=events,
                    send_in_sync_heartbeat=False,
                )
            except Exception:
                logger.exception("Failed to dispatch alerts after ingest")
        return run_id, len(events)
