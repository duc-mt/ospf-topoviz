"""
==============================================================================
Module Name:   correlation.py
Description:   Cross-checks the three views of an OSPF network - the LSDB topology, each router's
               neighbour table and its routing table (RIB) - and traces how a prefix is reached.
==============================================================================
What is compared with what:

* LSDB vs neighbour table: an adjacency the LSDB still advertises while the router's own table shows
  the neighbour stuck (Init / ExStart / ...) or gone; a Full neighbour the LSDB has no link for.
* Neighbour table now vs last run: state changes, lost and new neighbours (flaps).
* SPF vs RIB: Dijkstra over the LSDB graph from the polled router gives the cost and the first hops
  every intra-area prefix *should* have; the router's actual ``show ip route ospf`` is held against it.

How serious a finding is: **critical** and **warning** are reserved for what drops packets or cuts
the topology - a prefix missing from the routing table, a route through a neighbour that is not Full, an
adjacency stuck or gone, a lost neighbour. Everything that is valid but not ideal - a longer path than the
shortest, a missing ECMP path, a route another protocol overrides, a stale route, an LSDB that lags
behind a Full neighbour - is **info**: worth knowing, never an alarm.

External routes: when the polls also read the external LSAs (``polling.external``), the routers that
originate them are marked ASBRs with their prefixes, ``trace_prefix`` follows an external prefix to the
ASBR(s) and prices it the way OSPF does (E1 adds the cost to the ASBR, E2 does not), and an ASBR that no
polled router can reach, or that is not in the topology at all, is reported.

Limits (by design of the data collected): inter-area (Type 3) routes cannot be recomputed, and the
external routes of a router's RIB are not checked against the external LSAs, so both are reported as
"unverified". The RIB command only
lists OSPF routes, so a prefix absent from it can have been beaten by a lower-distance source, filtered, or
never installed - the report says which of these are possible, it cannot tell them apart. FRR and Junos
also print OSPF routes that lost to another source, and those *are* identified as overridden.
"""

from __future__ import annotations

import heapq
import ipaddress
import logging
import re
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field, replace
from itertools import pairwise
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from src.poller import SeedResult

import networkx as nx

from src import node_sort_key
from src.vendors.base import (
    INTERNAL_ROUTE_TYPES,
    ROUTE_E1,
    ROUTE_INTRA,
    ROUTE_N1,
    UNKNOWN_AREA,
    OSPFRoute,
    SourceDetail,
    state_severity,
)

logger = logging.getLogger(__name__)

CRITICAL, WARNING, INFO = "critical", "warning", "info"
SEVERITY_RANK = {CRITICAL: 0, WARNING: 1, INFO: 2}

# --- finding kinds -------------------------------------------------------------------------------
ADJ_NOT_FULL = "ADJ_NOT_FULL"  # LSDB advertises the adjacency, the neighbour table says it is not Full
ADJ_MISSING = "ADJ_MISSING"  # LSDB advertises the adjacency, the neighbour table does not list the neighbour
NBR_NOT_IN_LSDB = "NBR_NOT_IN_LSDB"  # neighbour is Full but the LSDB has no link to it
NBR_STATE_CHANGE = "NBR_STATE_CHANGE"  # neighbour state differs from the previous run
NBR_LOST = "NBR_LOST"  # neighbour was there last run, is gone now
NBR_NEW = "NBR_NEW"  # neighbour was not there last run
ROUTE_MISSING = (
    "ROUTE_MISSING"  # LSDB says reachable, the OSPF RIB has no such route (blackhole)
)
NEXTHOP_DOWN = "NEXTHOP_DOWN"  # route goes via a neighbour that is not Full (blackhole)
ROUTE_STALE = (
    "ROUTE_STALE"  # intra-area route in the RIB that no LSA in the LSDB advertises
)
ROUTE_OVERRIDDEN = (
    "ROUTE_OVERRIDDEN"  # OSPF route listed but another source won (lower distance)
)
COST_MISMATCH = (
    "COST_MISMATCH"  # RIB cost differs from the SPF cost (suboptimal routing)
)
NEXTHOP_MISMATCH = (
    "NEXTHOP_MISMATCH"  # RIB next hop is not on any LSDB shortest path (suboptimal)
)
ECMP_MISSING = "ECMP_MISSING"  # LSDB has more equal-cost paths than the RIB installed
RIB_EMPTY = "RIB_EMPTY"  # routing table collected but empty
AREA_UNPOLLED = "AREA_UNPOLLED"  # an OSPF area exists that no seed router covers (its part of the map is missing)
ASBR_UNKNOWN = "ASBR_UNKNOWN"  # external LSAs come from a router that has no router LSA in the topology
ASBR_UNREACHABLE = "ASBR_UNREACHABLE"  # a polled router has no path to an ASBR whose external routes it should use
ROUTER_MAX_METRIC = "ROUTER_MAX_METRIC"  # RFC 6987 max-metric stub-router advertisement (Transit traffic avoided)
SRLG_SHARED_RISK = (
    "SRLG_SHARED_RISK"  # ECMP paths share a single SRLG ID (correlated fiber-cut risk)
)

NEIGHBOR_KINDS = (
    ADJ_NOT_FULL,
    ADJ_MISSING,
    NBR_NOT_IN_LSDB,
    NBR_STATE_CHANGE,
    NBR_LOST,
    NBR_NEW,
)
FLAP_KINDS = (NBR_STATE_CHANGE, NBR_LOST, NBR_NEW)
BLACKHOLE_KINDS = (
    ROUTE_MISSING,
    NEXTHOP_DOWN,
    RIB_EMPTY,
)  # what really loses packets (a stale route is only information)
SUBOPTIMAL_KINDS = (ROUTE_OVERRIDDEN, COST_MISMATCH, NEXTHOP_MISMATCH, ECMP_MISSING)

_STATE_HINTS = {
    "Down": "no hellos seen: link, ACL or authentication problem",
    "Attempt": "no hellos seen from a configured NBMA neighbour: check reachability",
    "Init": "hellos arrive one way only: ACL/authentication, area, timers or packet loss on the return path",
    "ExStart": "stuck negotiating master/slave: typically an MTU mismatch or a duplicate router ID",
    "Exchange": "database exchange not completing: typically an MTU mismatch or packet loss",
    "Loading": "waiting for LSAs: packet loss, MTU, or a corrupt LSA",
    "2-Way": "bidirectional but not adjacent: expected only between two DROthers on a broadcast segment",
}
_STATE_SEVERITY = {
    "Down": CRITICAL,
    "Attempt": CRITICAL,
    "Init": CRITICAL,
    "ExStart": CRITICAL,
    "Exchange": CRITICAL,
    "Loading": WARNING,
    "2-Way": WARNING,
}


@dataclass
class Finding:
    """One thing the cross-check found worth a person's attention (JSON-friendly via ``to_dict``)."""

    category: str  # "neighbor" | "route"
    kind: str
    severity: str
    router: str  # the polled router whose tables were checked
    subject: str  # neighbour ID, or prefix
    message: str
    hint: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CorrelationReport:
    findings: list[Finding] = field(default_factory=list)
    #: One entry per polled router whose routing table was checked: counts of routes seen / verified / ok.
    rib_checks: list[dict[str, Any]] = field(default_factory=list)
    #: Which OSPF areas were polled and which were not (see ``audit_area_coverage``); always set by ``correlate``.
    area_coverage: AreaCoverage | None = None


# ====================================================================== SPF
@dataclass
class SpfResult:
    """Shortest-path tree from one router (equal-cost paths kept)."""

    source: str
    dist: dict[str, int]
    #: node -> the first routers on its shortest paths out of ``source`` (empty for ``source`` itself).
    first_hops: dict[str, set[str]]
    preds: dict[str, set[str]]

    def paths(self, target: str, limit: int = 8) -> list[list[str]]:
        """Up to ``limit`` shortest paths ``source -> ... -> target`` (node IDs, networks included)."""
        if target not in self.dist:
            return []
        found: list[list[str]] = []

        def walk(node: str, tail: list[str]) -> None:
            if len(found) >= limit:
                return
            if node == self.source:
                found.append([node, *tail])
                return
            for pred in sorted(self.preds.get(node, ()), key=node_sort_key):
                if pred == node or pred in tail:
                    continue
                walk(pred, [node, *tail])

        walk(target, [])
        return found


def _is_valid_metric(metric: Any) -> bool:
    return isinstance(metric, int) and not isinstance(metric, bool) and metric >= 0


def _edge_metric_for_area(attrs: dict[str, Any], area: str | None) -> int | None:
    """Return the lowest usable metric across primary + parallel_links for ``area`` (or any area if None)."""
    if (
        attrs.get("link_state") == "one-way"
    ):  # OSPF's SPF ignores a link the far end does not advertise back
        return None
    primary_area = attrs.get("area")
    candidates: list[int] = []
    if area is None or primary_area == area:
        metric = attrs.get("metric")
        if _is_valid_metric(metric):
            candidates.append(metric)
    for parallel in attrs.get("parallel_links") or ():
        p_area = parallel.get("area") or primary_area
        if area is None or p_area == area:
            p_metric = parallel.get("metric")
            if _is_valid_metric(p_metric):
                candidates.append(p_metric)
    return min(candidates) if candidates else None


def _usable(attrs: dict[str, Any], area: str | None) -> bool:
    return _edge_metric_for_area(attrs, area) is not None


def spf(graph: nx.DiGraph, source: str, area: str | None = None) -> SpfResult:
    """Dijkstra over the LSDB graph from ``source``, keeping every equal-cost path.

    Router->router and router->network edges cost their advertised metric; network->router edges cost 0.
    ``area`` restricts the walk to links of one area (intra-area routes are calculated per area).
    The first hop of a path is the first *router* after ``source`` (a shared segment is looked through).
    """

    def _prio(node: str) -> tuple[int, tuple]:
        return (
            0 if graph.nodes[node].get("type") == "network" else 1,
            node_sort_key(node),
        )

    dist = {source: 0}
    first: dict[str, set[str]] = {source: set()}
    preds: dict[str, set[str]] = {source: set()}
    settled: set[str] = set()
    heap: list[tuple[int, tuple[int, tuple], str]] = [(0, _prio(source), source)]
    while heap:
        d, _key, u = heapq.heappop(heap)
        if d > dist[u]:
            continue
        settled.add(u)
        for v, attrs in graph.adj[u].items():
            metric = _edge_metric_for_area(attrs, area)
            if metric is None:
                continue
            nd = d + metric
            if u == source:
                hops = {v}
            elif (
                graph.nodes[u].get("type") == "network" and u in first[u]
            ):  # first[u] == {u}: the segment itself
                hops = {v if x == u else x for x in first[u]}
            else:
                hops = set(first[u])
            if v not in dist or nd < dist[v]:
                dist[v], first[v], preds[v] = nd, hops, {u}
                heapq.heappush(heap, (nd, _prio(v), v))
            elif nd == dist[v]:
                added = hops - first[v]
                if added:
                    first[v] |= added
                    if v in settled:
                        heapq.heappush(heap, (nd, _prio(v), v))
                preds[v].add(u)
    return SpfResult(source, dist, first, preds)


# =============================================================== helpers
def _is_ip(text: Any) -> bool:
    try:
        ipaddress.IPv4Address(str(text))
        return True
    except ValueError:
        return False


def prefix_origins(graph: nx.DiGraph) -> dict[str, list[dict[str, Any]]]:
    """``prefix -> [{node, kind, metric, area}]``: who advertises what in the LSDB (Type 1 stubs, Type 2 networks)."""
    index: dict[str, list[dict[str, Any]]] = {}
    for node, attrs in graph.nodes(data=True):
        if attrs.get("type") == "router":
            for entry in attrs.get("prefixes") or ():
                index.setdefault(entry["prefix"], []).append(
                    {
                        "node": node,
                        "kind": "stub",
                        "metric": entry["metric"],
                        "area": entry["area"],
                    }
                )
        elif attrs.get("type") == "network" and attrs.get("prefix"):
            area = next(iter(attrs.get("areas") or ()), None)
            index.setdefault(attrs["prefix"], []).append(
                {"node": node, "kind": "transit", "metric": 0, "area": area}
            )
    return index


def ip_owners(graph: nx.DiGraph, details: Iterable[SourceDetail]) -> dict[str, str]:
    """Interface address -> router ID, from the LSDB (each router's own address on its links) and neighbour tables."""
    owners: dict[str, str] = {}
    for u, _v, attrs in graph.edges(data=True):
        ip = attrs.get("interface_address")
        if ip and _is_ip(ip) and graph.nodes[u].get("type") == "router":
            owners.setdefault(str(ip), u)
    for detail in details:
        for nbr in detail.neighbors:
            if nbr.address:
                owners.setdefault(nbr.address, nbr.router_id)
    return owners


class IpResolver:
    """Finds the router a next-hop *interface address* belongs to.

    A routing table names its next hops by the neighbour's interface IP on the shared link, while the
    topology is made of router IDs, and the two are different numbers. The address is looked up, in order of
    trust, in:

    1. the polled router's **own neighbour table** (the neighbour's ID and interface address as its Hellos
       reported them - first-hand);
    2. the LSDB: the **link data** every Router LSA gives for its own interface on each link;
    3. any other polled router's neighbour table;
    4. the router IDs themselves (a router whose ID is also an interface address);
    5. the segment the address sits on: a transit network, or a point-to-point subnet, that has exactly one
       router other than the polled one.

    ``resolve`` returns ``None`` when it cannot tell - callers must then not judge that next hop.
    """

    def __init__(self, graph: nx.DiGraph, details: Iterable[SourceDetail]) -> None:
        self.graph = graph
        self.lsdb: dict[str, str] = {}
        for u, _v, attrs in graph.edges(data=True):
            ip = attrs.get("interface_address")
            if ip and _is_ip(ip) and graph.nodes[u].get("type") == "router":
                self.lsdb.setdefault(str(ip), u)
        self.table: dict[
            str, dict[str, str]
        ] = {}  # polled router -> {neighbour address: neighbour ID}
        self.heard: dict[str, str] = {}
        for detail in details:
            for nbr in detail.neighbors:
                if nbr.address:
                    if detail.router_id:
                        self.table.setdefault(detail.router_id, {})[nbr.address] = (
                            nbr.router_id
                        )
                    self.heard.setdefault(nbr.address, nbr.router_id)

    def resolve(self, ip: str, via: str | None = None) -> str | None:
        """The router owning ``ip``; ``via`` is the polled router whose next hop it is."""
        if via and ip in self.table.get(via, {}):
            return self.table[via][ip]
        if ip in self.lsdb:
            return self.lsdb[ip]
        if ip in self.heard:
            return self.heard[ip]
        if ip in self.graph and self.graph.nodes[ip].get("type") == "router":
            return ip
        return self._by_segment(ip, via)

    def _by_segment(self, ip: str, via: str | None) -> str | None:
        graph = self.graph
        if not via or via not in graph or not _is_ip(ip):
            return None
        address = ipaddress.IPv4Address(ip)
        candidates: set[str] = set()
        for seg in graph.successors(via):
            if (
                graph.nodes[seg].get("type") == "network"
                and graph.nodes[seg].get("prefix")
                and address
                in ipaddress.ip_network(graph.nodes[seg]["prefix"], strict=False)
            ):
                candidates |= {
                    r
                    for r in graph.successors(seg)
                    if r != via and graph.nodes[r].get("type") == "router"
                }
        if len(candidates) == 1:
            return next(iter(candidates))
        # point to point: a subnet the polled router and exactly one adjacent router both advertise
        own = {e["prefix"] for e in graph.nodes[via].get("prefixes") or ()}
        for prefix in own:
            if address not in ipaddress.ip_network(prefix, strict=False):
                continue
            sharing = {
                other
                for other, attrs in graph.adj[via].items()
                if graph.nodes[other].get("type") == "router"
                and attrs.get("link_type") == "point-to-point"
                and any(
                    e["prefix"] == prefix
                    for e in graph.nodes[other].get("prefixes") or ()
                )
            }
            if len(sharing) == 1:
                return next(iter(sharing))
        return None


def _origin_cost(result: SpfResult, origin: dict[str, Any]) -> int | None:
    node = origin["node"]
    if node not in result.dist:
        return None
    return result.dist[node] + (origin["metric"] if origin["kind"] == "stub" else 0)


def _attached(graph: nx.DiGraph, router: str, origin: dict[str, Any]) -> bool:
    """True if ``router`` itself owns the prefix (advertises it, or sits on the transit segment)."""
    if origin["node"] == router:
        return True
    return origin["kind"] == "transit" and graph.has_edge(router, origin["node"])


# ====================================================== neighbour vs LSDB
def _expected_adjacencies(
    graph: nx.DiGraph, router: str
) -> list[tuple[str, bool, str]]:
    """``(neighbour, must_be_full, link kind)`` for every adjacency the LSDB says ``router`` has.

    A point-to-point link needs a Full neighbour. On a shared segment only adjacencies with the DR (or, if
    ``router`` is the DR, with everyone) must be Full; between two DROthers 2-Way is fine.
    """
    wanted: list[tuple[str, bool, str]] = []
    for target, attrs in graph.adj[router].items():
        if attrs.get("link_state") == "one-way":
            continue
        kind = attrs.get("link_type")
        if kind == "point-to-point" and graph.nodes[target].get("type") == "router":
            wanted.append((target, True, "p2p"))
        elif kind == "transit" and graph.nodes[target].get("type") == "network":
            dr = graph.nodes[target].get("dr")
            for other in graph.adj[target]:
                if other != router and graph.nodes[other].get("type") == "router":
                    wanted.append((other, dr in (router, other), "transit"))
    return wanted


def _linked(graph: nx.DiGraph, router: str, neighbor: str) -> bool:
    if graph.has_edge(router, neighbor):
        return True
    return any(
        graph.nodes[seg].get("type") == "network" and graph.has_edge(seg, neighbor)
        for seg in graph.adj[router]
    )


def neighbor_findings(graph: nx.DiGraph, detail: SourceDetail) -> list[Finding]:
    """Hold one router's neighbour table against the adjacencies its LSDB entry advertises."""
    router = detail.router_id
    if not router or router not in graph or not detail.neighbors_known:
        return []
    table: dict[str, list] = {}
    for nbr in detail.neighbors:
        table.setdefault(nbr.router_id, []).append(nbr)

    out: list[Finding] = []
    expected_by_nbr: dict[str, list[tuple[bool, str]]] = {}
    for neighbor, must_be_full, kind in _expected_adjacencies(graph, router):
        expected_by_nbr.setdefault(neighbor, []).append((must_be_full, kind))
    seen: set[str] = set(expected_by_nbr)
    for neighbor, specs in expected_by_nbr.items():
        kind = specs[0][1]
        all_must_full = all(mf for mf, _ in specs)
        rows = table.get(neighbor)
        if not rows:
            out.append(
                Finding(
                    "neighbor",
                    ADJ_MISSING,
                    WARNING,
                    router,
                    neighbor,
                    f"LSDB shows {router} adjacent to {neighbor} ({kind}) but {neighbor} is not in its neighbour table",
                    "the LSA has not aged out/been re-originated yet, or hellos are no longer received",
                    {"link": kind},
                )
            )
            continue
        for row in rows:
            row_must_full = all_must_full or (row.role in ("DR", "BDR"))
            acceptable = row.state == "Full" or (
                not row_must_full and row.state == "2-Way"
            )
            if not acceptable:
                hint = _STATE_HINTS.get(row.state, "")
                out.append(
                    Finding(
                        "neighbor",
                        ADJ_NOT_FULL,
                        _STATE_SEVERITY.get(row.state, WARNING),
                        router,
                        neighbor,
                        f"LSDB has {router} -> {neighbor} but the neighbour is {row.state}"
                        + (f" on {row.interface}" if row.interface else ""),
                        hint,
                        {"state": row.state, "interface": row.interface, "link": kind},
                    )
                )

    for neighbor, rows in table.items():
        if (
            any(r.state == "Full" for r in rows)
            and neighbor not in seen
            and not _linked(graph, router, neighbor)
        ):
            first = rows[0]
            out.append(
                Finding(
                    "neighbor",
                    NBR_NOT_IN_LSDB,
                    INFO,
                    router,
                    neighbor,
                    f"{neighbor} is Full with {router}"
                    + (f" on {first.interface}" if first.interface else "")
                    + " but the LSDB has no link between them",
                    "the LSDB is stale or incomplete (another area/process, or this seed's area was not polled)",
                    {"interface": first.interface},
                )
            )
    return out


def flap_findings(
    current: Sequence[dict],
    previous: Sequence[dict] | None,
    *,
    current_polled: Sequence[str] | None = None,
    previous_polled: Sequence[str] | None = None,
) -> list[Finding]:
    """Neighbour changes since the previous accepted run (state changes, lost and new neighbours).

    Only routers whose neighbour table was read in *both* runs are compared, so polling a different set
    of seeds does not look like a mass neighbour loss.
    """
    if not previous and not previous_polled:
        return []
    prev_rows = previous or ()
    cur_routers = {r["router"] for r in current} | set(current_polled or ())
    prev_routers = {r["router"] for r in prev_rows} | set(previous_polled or ())
    common = cur_routers & prev_routers

    def key(row: dict) -> tuple:
        return (row["router"], row["neighbor"], row.get("interface") or "")

    now = {key(r): r for r in current if r["router"] in common}
    before = {key(r): r for r in prev_rows if r["router"] in common}
    out: list[Finding] = []
    for k in sorted(
        set(now) | set(before),
        key=lambda k: (node_sort_key(k[0]), node_sort_key(k[1]), k[2]),
    ):
        old, new = before.get(k), now.get(k)
        router, neighbor, interface = k
        where = f" on {interface}" if interface else ""
        if old and new and old["state"] != new["state"]:
            worse = state_severity(new["state"]) > state_severity(old["state"])
            sev = _STATE_SEVERITY.get(new["state"], WARNING) if worse else INFO
            out.append(
                Finding(
                    "neighbor",
                    NBR_STATE_CHANGE,
                    sev,
                    router,
                    neighbor,
                    f"{router} <-> {neighbor}{where}: {old['state']} -> {new['state']}",
                    _STATE_HINTS.get(new["state"], "") if worse else "recovered",
                    {
                        "previous": old["state"],
                        "state": new["state"],
                        "interface": interface or None,
                    },
                )
            )
        elif old and not new:
            out.append(
                Finding(
                    "neighbor",
                    NBR_LOST,
                    CRITICAL if old["state"] == "Full" else WARNING,
                    router,
                    neighbor,
                    f"{router} lost neighbour {neighbor}{where} (was {old['state']})",
                    "link down, hellos lost, or the neighbour was shut down",
                    {"previous": old["state"], "interface": interface or None},
                )
            )
        elif new and not old:
            out.append(
                Finding(
                    "neighbor",
                    NBR_NEW,
                    INFO if new["state"] == "Full" else WARNING,
                    router,
                    neighbor,
                    f"{router} has a new neighbour {neighbor}{where} ({new['state']})",
                    "",
                    {"state": new["state"], "interface": interface or None},
                )
            )
    return out


# ===================================================== SPF vs routing table
def _first_hop_routers(graph: nx.DiGraph, hops: Iterable[str]) -> set[str]:
    return {h for h in hops if graph.nodes[h].get("type") == "router"}


def _merge_rib_routes(routes: Sequence[OSPFRoute]) -> dict[str, OSPFRoute]:
    """Combine equal-best duplicate-CIDR ECMP route records without mutating inputs."""
    rib: dict[str, OSPFRoute] = {}
    for route in routes:
        current = rib.get(route.cidr)
        if current is None or (route.active and not current.active):
            rib[route.cidr] = replace(route, next_hops=list(route.next_hops))
            continue
        if route.active != current.active:
            continue
        if (
            route.metric is not None
            and current.metric is not None
            and route.metric < current.metric
        ):
            rib[route.cidr] = replace(route, next_hops=list(route.next_hops))
        elif (
            route.metric is None
            or current.metric is None
            or route.metric == current.metric
        ):
            seen_hops = {(h.ip, h.interface) for h in current.next_hops}
            merged_hops = list(current.next_hops)
            for hop in route.next_hops:
                key = (hop.ip, hop.interface)
                if key not in seen_hops:
                    seen_hops.add(key)
                    merged_hops.append(hop)
            rib[route.cidr] = replace(
                current,
                metric=current.metric if current.metric is not None else route.metric,
                next_hops=merged_hops,
            )
    return rib


def route_findings(
    graph: nx.DiGraph,
    detail: SourceDetail,
    index: dict[str, list[dict[str, Any]]],
    resolver: IpResolver,
) -> tuple[list[Finding], dict[str, Any]]:
    """Check one router's OSPF routing table against what SPF over its LSDB predicts.

    Strictly verified: intra-area prefixes of the areas the router belongs to (that is where Type 1/2
    LSAs are complete). Everything else in the RIB is counted as unverified, not judged.
    """
    router = detail.router_id
    check = {
        "router": router,
        "routes": len(detail.routes or ()),
        "expected": 0,
        "verified": 0,
        "unverified": 0,
        "ok": 0,
    }
    if not router or router not in graph or detail.routes is None:
        return [], check
    areas = sorted(graph.nodes[router].get("areas") or ())
    trees = {area: spf(graph, router, area) for area in areas}

    # What the RIB should hold: prefix -> (cost, first-hop routers, origins)
    expected: dict[str, tuple[int, set[str], list[dict[str, Any]]]] = {}
    for prefix, origins in index.items():
        if any(_attached(graph, router, o) for o in origins):
            continue  # a connected/own prefix: its Connected route beats OSPF, so it is not in the OSPF RIB
        best: int | None = None
        hops: set[str] = set()
        usable = []
        for origin in origins:
            tree = trees.get(origin["area"])
            cost = _origin_cost(tree, origin) if tree else None
            if cost is None:
                continue
            usable.append(origin)
            node_hops = _first_hop_routers(graph, tree.first_hops[origin["node"]])
            if best is None or cost < best:
                best, hops = cost, set(node_hops)
            elif cost == best:
                hops |= node_hops
        if best is not None:
            expected[prefix] = (best, hops, usable)
    check["expected"] = len(expected)

    rib = _merge_rib_routes(detail.routes)

    findings: list[Finding] = []
    if not rib:
        if expected:
            findings.append(
                Finding(
                    "route",
                    RIB_EMPTY,
                    WARNING,
                    router,
                    "-",
                    f"the OSPF routing table of {router} is empty but the LSDB advertises {len(expected)} prefix(es)",
                    "the command printed nothing usable, or OSPF routes are not installed; check the raw output "
                    "(--save-raw)",
                )
            )
        return findings, check

    states = {}
    for nbr in detail.neighbors:
        states.setdefault(nbr.router_id, []).append(nbr.state)

    for prefix, (cost, hops, origins) in sorted(
        expected.items(), key=lambda kv: node_sort_key(kv[0].split("/")[0])
    ):
        route = rib.get(prefix)
        who = ", ".join(sorted({o["node"] for o in origins}, key=node_sort_key))
        if route is None:
            findings.append(
                Finding(
                    "route",
                    ROUTE_MISSING,
                    CRITICAL,
                    router,
                    prefix,
                    f"{prefix} is advertised by {who} (SPF cost {cost}) but {router} has no OSPF route for it",
                    "overridden by a lower-distance route (static/BGP), filtered (distribute-list / prefix-list) or "
                    "not installed; `show ip route <prefix>` shows which",
                    {"expected_cost": cost, "origins": who},
                )
            )
            continue
        check["verified"] += 1
        if not route.active and any(h.ip for h in route.next_hops):
            findings.append(
                Finding(
                    "route",
                    ROUTE_OVERRIDDEN,
                    INFO,
                    router,
                    prefix,
                    f"{prefix}: the OSPF route is listed but not the active one on {router}",
                    "another source with a lower administrative distance (static/BGP/...) is being used instead",
                    {"distance": route.distance},
                )
            )
            continue
        problem = False
        if (
            route.metric is not None
            and route.route_type in INTERNAL_ROUTE_TYPES
            and route.metric != cost
        ):
            problem = True
            findings.append(
                Finding(
                    "route",
                    COST_MISMATCH,
                    INFO,
                    router,
                    prefix,
                    f"{prefix}: routing table cost {route.metric}, SPF over the LSDB gives {cost}",
                    "the RIB is not following the shortest path (stale route, changed metric not yet flooded, "
                    "or SPF running late)"
                    if route.metric > cost
                    else "the RIB cost is lower than the LSDB allows (stale route, or a metric the LSDB does not show)",
                    {"rib_cost": route.metric, "spf_cost": cost},
                )
            )
        resolved_hops = [
            (h.ip, resolver.resolve(h.ip, router)) for h in route.next_hops if h.ip
        ]
        via_all = {r for _, r in resolved_hops}
        resolved_via = {r for r in via_all if r is not None}
        has_unresolved = None in via_all
        hop_count = len(resolved_via) + sum(1 for _, r in resolved_hops if r is None)
        if via_all and not has_unresolved:  # every next hop identified
            stray = resolved_via - hops
            if stray and hops:
                problem = True
                findings.append(
                    Finding(
                        "route",
                        NEXTHOP_MISMATCH,
                        INFO,
                        router,
                        prefix,
                        f"{prefix}: next hop via {', '.join(sorted(stray, key=node_sort_key))} is not on a shortest path "
                        f"(SPF: via {', '.join(sorted(hops, key=node_sort_key))})",
                        "traffic takes a longer path than the LSDB allows",
                        {"rib": sorted(resolved_via), "spf": sorted(hops)},
                    )
                )
            elif hops - resolved_via:
                problem = True
                findings.append(
                    Finding(
                        "route",
                        ECMP_MISSING,
                        INFO,
                        router,
                        prefix,
                        f"{prefix}: SPF has {len(hops)} equal-cost paths, the RIB installs {len(resolved_via)} "
                        f"(missing via {', '.join(sorted(hops - resolved_via, key=node_sort_key))})",
                        "maximum-paths limit, a filtered path, or a path still being installed",
                        {"rib": sorted(resolved_via), "spf": sorted(hops)},
                    )
                )
        if resolved_via:
            broken = {}  # next-hop router -> its non-Full state (a router with any Full adjacency is fine)
            for hop_router in resolved_via:
                seen_states = states.get(hop_router, [])
                bad = [st for st in seen_states if st not in ("Full", "2-Way")]
                if bad and "Full" not in seen_states:
                    broken[hop_router] = bad[0]
            if broken:
                problem = True
                everything = (not has_unresolved) and set(broken) == resolved_via
                names = ", ".join(
                    f"{r} ({st})"
                    for r, st in sorted(
                        broken.items(), key=lambda kv: node_sort_key(kv[0])
                    )
                )
                findings.append(
                    Finding(
                        "route",
                        NEXTHOP_DOWN,
                        CRITICAL if everything else WARNING,
                        router,
                        prefix,
                        f"{prefix} points at {names}, whose adjacency is not Full"
                        + (
                            ""
                            if everything
                            else f" ({len(broken)} of {hop_count} next hops)"
                        ),
                        "traffic to this prefix is blackholed until the adjacency recovers"
                        if everything
                        else "the share of traffic hashed onto the broken path is blackholed until the adjacency recovers",
                        {"next_hop_routers": sorted(broken), "states": dict(broken)},
                    )
                )
        if not problem:
            check["ok"] += 1

    flushing = {
        p
        for entry in graph.graph.get("flushing_lsas") or ()
        for p in entry.get("prefixes") or ()
    }
    for route in rib.values():
        if route.cidr in expected:
            continue
        if (
            route.cidr not in index
            and route.route_type == ROUTE_INTRA
            and route.cidr not in flushing
        ):
            findings.append(
                Finding(
                    "route",
                    ROUTE_STALE,
                    INFO,
                    router,
                    route.cidr,
                    f"{route.cidr}: {router} has an intra-area route that no LSA in the LSDB advertises",
                    "a stale route, or the LSDB is missing the area that originates it",
                    {"rib_cost": route.metric},
                )
            )
        else:
            check["unverified"] += (
                1  # inter-area / external / own prefix: not derivable from Type 1/2 LSAs
            )
    return findings, check


# ============================================================ area coverage
_AREA_TAG = re.compile(r"^area\s*([0-9][0-9.]*)$", re.IGNORECASE)
#: How many candidate seed routers are named per missing area (the best ones first).
MAX_CANDIDATES = 4


def area_key(area: Any) -> str:
    """Canonical spelling of an area ID: ``"0"`` and ``"0.0.0.0"`` are the same area."""
    text = str(area).strip()
    if text.isdigit():
        try:
            return str(ipaddress.IPv4Address(int(text)))
        except ValueError:
            pass
    return text


def _real_area(area: Any) -> str | None:
    """The canonical area ID, or ``None`` for an empty / platform-did-not-say value."""
    text = area_key(area) if area is not None else ""
    return None if text in ("", UNKNOWN_AREA, "None") else text


@dataclass
class MissingArea:
    """An area that exists but that no seed router covers, with where to look for a seed."""

    #: The area ID, or ``None`` when an area clearly exists behind an ABR but nothing says which one.
    area: str | None
    #: Why we think it exists (one sentence each).
    evidence: list[str] = field(default_factory=list)
    #: Router IDs worth adding as a seed, best first.
    candidates: list[str] = field(default_factory=list)

    @property
    def named(self) -> bool:
        return self.area is not None


@dataclass
class AreaCoverage:
    """Which OSPF areas the polled seeds cover, and which they do not."""

    #: Polled area -> the seed routers that read it (empty when the seeds are not known by name).
    polled: dict[str, list[str]] = field(default_factory=dict)
    missing: list[MissingArea] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.missing

    def to_dict(self) -> dict[str, Any]:
        return {
            "complete": self.complete,
            "polled": [
                {"area": a, "seeds": list(self.polled[a])}
                for a in sorted(self.polled, key=node_sort_key)
            ],
            "missing": [asdict(m) | {"named": m.named} for m in self.missing],
        }

    def findings(self) -> list[Finding]:
        """One ``AREA_UNPOLLED`` finding per missing area.

        A *named* area (its ID is known) is a warning: part of the map is missing. An area known only
        as "something behind an ABR" is information: it is probably there, but it cannot be named.
        """
        out: list[Finding] = []
        for miss in self.missing:
            cands = ", ".join(miss.candidates)
            if miss.named:
                message = (
                    f"Area {miss.area} was not polled: no seed router covers it, so its routers "
                    "and links are missing from the topology"
                )
                where = f" (e.g. {cands})" if cands else ""
                hint = (
                    f"Add at least one router of area {miss.area}{where} to the seeds in "
                    "settings.yaml to draw its full topology"
                )
            else:
                message = (
                    f"At least one more area lies behind ABR {cands or '?'}, but its ID is not "
                    "visible in the LSAs read, so it was not polled"
                )
                hint = (
                    "Add a router from the far side of the ABR"
                    + (f" (e.g. {cands})" if cands else "")
                    + " to the seeds in settings.yaml to draw that area"
                )
            out.append(
                Finding(
                    category="area",
                    kind=AREA_UNPOLLED,
                    severity=WARNING if miss.named else INFO,
                    router=miss.candidates[0] if miss.candidates else "",
                    subject=miss.area or "unknown",
                    message=message,
                    hint=hint,
                    data={
                        "area": miss.area,
                        "candidates": list(miss.candidates),
                        "evidence": list(miss.evidence),
                    },
                )
            )
        return out


@dataclass
class _Seed:
    name: str
    router_id: str | None = None
    ok: bool | None = None  # None = nobody said
    tags: set[str] = field(default_factory=set)


def _tag_areas(tags: Iterable[Any]) -> set[str]:
    """Areas a seed was labelled with in settings.yaml (``Area0``, ``Area 2``, ``area 0.0.0.1``)."""
    found = set()
    for tag in tags or ():
        m = _AREA_TAG.match(str(tag).strip())
        if m and (area := _real_area(m.group(1))):
            found.add(area)
    return found


def _seed_records(
    graph: nx.DiGraph, details: Iterable[SourceDetail], seeds: Iterable[Any]
) -> list[_Seed]:
    """Every seed router we can name, merged from the three places that mention them.

    ``details`` (answered routers), ``graph.graph["sources"]`` (the poll summary stored with the
    topology) and ``seeds`` (``poller.SeedResult``-like objects or dicts: ``host``, ``status``,
    ``tags``) overlap; entries with the same name are one seed.
    """
    records: dict[str, _Seed] = {}

    def note(name: Any, router_id: Any, ok: bool | None, tags: Iterable[Any]) -> None:
        if not name:
            return
        rec = records.setdefault(str(name), _Seed(str(name)))
        rec.router_id = rec.router_id or (str(router_id) if router_id else None)
        if ok is True or (ok is False and rec.ok is None):
            rec.ok = ok
        rec.tags |= _tag_areas(tags)

    for d in details:
        note(d.name, d.router_id, True, ())
    for src in graph.graph.get("sources") or []:
        if isinstance(src, dict):
            status = src.get("status")
            skipped = status == "skipped"
            note(
                src.get("name"),
                src.get("router_id"),
                None if status is None or skipped else status == "ok",
                src.get("tags") or (),
            )
    for seed in seeds or ():
        get = (
            seed.get
            if isinstance(seed, dict)
            else lambda k, _s=seed: getattr(_s, k, None)
        )
        status = get("status")
        skipped = (
            status == "SKIPPED"
        )  # fallback mode: never needed, says nothing about coverage
        note(
            get("host") or get("name"),
            get("router_id"),
            None if status is None or skipped else status == "SUCCEEDED",
            get("tags") or (),
        )
    return list(records.values())


def audit_area_coverage(
    graph: nx.DiGraph,
    details: Sequence[SourceDetail] = (),
    seeds: Sequence[SeedResult | dict[str, Any] | Any] = (),
) -> AreaCoverage:
    """Report coverage at the level of OSPF *areas*, not individual routers.

    A seed router reads the Type 1/2 LSAs of every area it is attached to, so an area is *polled* when
    its LSAs are in the graph. An area nobody read leaves no LSAs behind, so it can only be found from
    side evidence, strongest first:

    * a seed labelled ``Area N`` in settings.yaml that is not in the graph (it failed, or its area was empty);
    * a neighbour-table row naming an area the graph does not have;
    * an ABR (B bit set) of which only one area is visible - the border it was flagged for leads
      somewhere nothing was read. A seed that *is* the ABR read all of its areas, so it does not count.

    Candidate seeds for a missing area are the routers that border it: the neighbour in that area, the
    seed that should have covered it, then the hidden ABRs.
    """
    polled: set[str] = set()
    for _node, attrs in graph.nodes(data=True):
        polled |= {a for a in map(_real_area, attrs.get("areas") or []) if a}
    for _u, _v, attrs in graph.edges(data=True):
        if area := _real_area(attrs.get("area")):
            polled.add(area)

    records = _seed_records(graph, details, seeds)
    answered = {r.router_id for r in records if r.router_id and r.ok is not False}
    via: dict[str, list[str]] = {a: [] for a in polled}
    for rec in records:
        if rec.ok is False or not rec.router_id or rec.router_id not in graph:
            continue
        for area in map(_real_area, graph.nodes[rec.router_id].get("areas") or []):
            if area in via and rec.name not in via[area]:
                via[area].append(rec.name)

    named: dict[str, MissingArea] = {}

    def want(area: str) -> MissingArea:
        return named.setdefault(area, MissingArea(area))

    for rec in records:
        for area in sorted(rec.tags - polled, key=node_sort_key):
            miss = want(area)
            miss.evidence.append(
                f"Seed {rec.name} is labelled Area {area}, "
                + (
                    "but it could not be polled."
                    if rec.ok is False
                    else "but no LSA of that area was read."
                )
            )
            miss.candidates.append(rec.router_id or rec.name)
    for detail in details:
        for nbr in detail.neighbors:
            area = _real_area(nbr.area)
            if area and area not in polled:
                miss = want(area)
                miss.evidence.append(
                    f"{detail.router_id or detail.name} has neighbour {nbr.router_id} in area {area}, "
                    "which no seed covers."
                )
                miss.candidates.insert(0, nbr.router_id)

    hidden: list[tuple[str, list[str]]] = []
    for node, attrs in sorted(
        graph.nodes(data=True), key=lambda item: node_sort_key(item[0])
    ):
        if not attrs.get("abr") or node in answered:
            continue
        seen = sorted(
            {a for a in map(_real_area, attrs.get("areas") or []) if a},
            key=node_sort_key,
        )
        if len(seen) <= 1:
            hidden.append((node, seen))

    missing: list[MissingArea] = []
    for area in sorted(named, key=node_sort_key):
        miss = named[area]
        for abr, seen in hidden:
            miss.evidence.append(
                f"ABR {abr} borders more areas than the one visible here "
                f"({', '.join(seen) or 'none'}), so it may be the way into area {area}."
            )
            miss.candidates.append(abr)
        miss.candidates = [c for c in dict.fromkeys(miss.candidates) if c][
            :MAX_CANDIDATES
        ]
        missing.append(miss)
    if hidden and not named:
        raw_candidates = [abr for abr, _seen in hidden]
        missing.append(
            MissingArea(
                None,
                [
                    f"ABR {abr} has the border-router bit set but only area "
                    f"{', '.join(seen) or '?'} is visible on it."
                    for abr, seen in hidden
                ],
                [c for c in dict.fromkeys(raw_candidates) if c][:MAX_CANDIDATES],
            )
        )
    return AreaCoverage(
        polled={a: via[a] for a in sorted(via, key=node_sort_key)}, missing=missing
    )


# ========================================================= external routes (ASBRs)
def external_origins(graph: nx.DiGraph) -> dict[str, list[dict[str, Any]]]:
    """``prefix -> [{node, kind, metric, metric_type, forwarding_address, tag, area}]``: the external routes
    (Type 5 / Type 7 LSAs) the ASBRs of the topology inject. ``node`` is the ASBR's router ID."""
    index: dict[str, list[dict[str, Any]]] = {}
    for node, attrs in graph.nodes(data=True):
        if attrs.get("type") != "router":
            continue
        for entry in attrs.get("externals") or ():
            index.setdefault(entry["prefix"], []).append(
                {
                    "node": node,
                    "kind": "external",
                    "metric": entry["metric"],
                    "metric_type": entry["metric_type"],
                    "forwarding_address": entry.get("forwarding_address"),
                    "tag": entry.get("tag"),
                    "area": entry.get("area"),
                }
            )
    return index


def asbr_unknown_findings(graph: nx.DiGraph) -> list[Finding]:
    """One info finding per router that advertises external routes but is not part of the topology.

    Its external LSAs reach every router (Type 5 floods the whole domain) while its own router LSA lives in
    an area nobody read, so SPF has no way to tell how far away it is. Needs nothing but the graph.
    """
    return [
        Finding(
            "route",
            ASBR_UNKNOWN,
            INFO,
            asbr,
            asbr,
            f"{asbr} advertises external routes but has no router LSA in the topology",
            "its area was probably not polled: add a seed router there (see the area coverage check)",
        )
        for asbr in graph.graph.get("external_unattached") or []
    ]


def asbr_findings(graph: nx.DiGraph, detail: SourceDetail) -> list[Finding]:
    """A polled router that has no usable path to an ASBR cannot use that ASBR's external routes."""
    router = detail.router_id
    if not router or router not in graph:
        return []
    router_areas = set(graph.nodes[router].get("areas") or ())
    reachable = spf(graph, router).dist
    findings = []
    for node, attrs in graph.nodes(data=True):
        externals = attrs.get("externals")
        if not externals or node == router or node in reachable:
            continue
        visible = [
            e
            for e in externals
            if e.get("area") is None or e.get("area") in router_areas
        ]
        if not visible:
            continue
        findings.append(
            Finding(
                "route",
                ASBR_UNREACHABLE,
                WARNING,
                router,
                node,
                f"{router} has no path to ASBR {node} in the LSDB: its {len(visible)} external route(s) "
                "are unusable from there",
                "the LSDB graph has no usable link towards this ASBR (a one-way link, a missing adjacency or "
                "an area that was not polled)",
                {"prefixes": [e["prefix"] for e in visible][:20]},
            )
        )
    return findings


def max_metric_findings(graph: nx.DiGraph) -> list[Finding]:
    """Emit an info finding for any router advertising RFC 6987 max-metric (65535) transit links."""
    findings: list[Finding] = []
    for node, attrs in sorted(
        graph.nodes(data=True), key=lambda item: node_sort_key(item[0])
    ):
        if attrs.get("type") == "router" and attrs.get("max_metric"):
            areas = attrs.get("max_metric_areas") or attrs.get("areas") or []
            area_txt = f" in area {', '.join(areas)}" if areas else ""
            findings.append(
                Finding(
                    category="topology",
                    kind=ROUTER_MAX_METRIC,
                    severity=INFO,
                    router=node,
                    subject=node,
                    message=(
                        f"Router {node} is advertising max-metric (65535){area_txt} "
                        "(RFC 6987 stub-router mode)"
                    ),
                    hint=(
                        "router is advertising max-metric (RFC 6987) stub-router mode; "
                        "transit traffic avoids it"
                    ),
                    data={"areas": list(areas)},
                )
            )
    return findings


def _active_non_attachment_srlgs_and_mult(
    attrs: dict[str, Any], area: str | None
) -> tuple[frozenset[int], int] | None:
    """Return ``(fatal_srlgs, min_metric_link_count)`` for active parallel links in ``area``.

    An SRLG brings down the directed edge only when every active lowest-metric link carries it.
    """
    primary_area = attrs.get("area")
    candidates: list[tuple[int, set[int]]] = []
    if area is None or primary_area == area:
        metric = attrs.get("metric")
        if _is_valid_metric(metric):
            candidates.append((metric, set((attrs.get("te") or {}).get("srlgs") or ())))
    for parallel in attrs.get("parallel_links") or ():
        p_area = parallel.get("area") or primary_area
        if area is None or p_area == area:
            p_metric = parallel.get("metric")
            if _is_valid_metric(p_metric):
                candidates.append(
                    (p_metric, set((parallel.get("te") or {}).get("srlgs") or ()))
                )
    if not candidates:
        return None
    min_metric = min(m for m, _ in candidates)
    active = [s for m, s in candidates if m == min_metric]
    fatal = frozenset(set.intersection(*active)) if active else frozenset()
    return fatal, len(active)


def _active_edge_srlgs_and_mult(
    graph: nx.DiGraph, u: str, v: str, area: str | None
) -> tuple[frozenset[int], int] | None:
    """Return ``(fatal_srlgs, multiplicity)`` for directed edge ``(u, v)`` within ``area``."""
    attrs = graph.edges.get((u, v))
    if attrs is None or attrs.get("link_state") == "one-way":
        return None
    if attrs.get("link_type") == "attachment":
        if (area is not None and attrs.get("area") != area) or not _is_valid_metric(
            attrs.get("metric")
        ):
            return None
        direct = set((attrs.get("te") or {}).get("srlgs") or ())
        if (v, u) in graph.edges:
            rev = graph.edges[v, u]
            if rev.get("link_type") != "attachment":
                rev_info = _active_non_attachment_srlgs_and_mult(rev, area)
                if rev_info is not None:
                    direct |= rev_info[0]
        return frozenset(direct), 1
    return _active_non_attachment_srlgs_and_mult(attrs, area)


def _count_ecmp_paths(
    target: str,
    preds: dict[str, set[str]],
    edge_info: dict[tuple[str, str], tuple[frozenset[int], int]],
    memo: dict[str, int],
    visiting: set[str],
) -> int:
    if target in memo:
        return memo[target]
    if target in visiting:
        return 0
    visiting.add(target)
    total = 0
    for pred in preds.get(target) or ():
        _fs, mult = edge_info.get((pred, target), (frozenset(), 1))
        total += _count_ecmp_paths(pred, preds, edge_info, memo, visiting) * mult
    visiting.remove(target)
    memo[target] = total
    return total


def srlg_findings(graph: nx.DiGraph) -> list[Finding]:
    """Emit warnings when every equal-cost path between a router and destination shares a common SRLG ID."""
    areas_with_srlgs: set[str | None] = set()
    for _u, _v, attrs in graph.edges(data=True):
        if (attrs.get("te") or {}).get("srlgs"):
            areas_with_srlgs.add(attrs.get("area"))
        primary_area = attrs.get("area")
        for parallel in attrs.get("parallel_links") or ():
            if (parallel.get("te") or {}).get("srlgs"):
                areas_with_srlgs.add(parallel.get("area") or primary_area)
    if not areas_with_srlgs:
        return []

    findings: list[Finding] = []
    seen_keys: set[tuple[str, str, tuple[int, ...]]] = set()
    for area in sorted(areas_with_srlgs, key=lambda a: "" if a is None else str(a)):
        edge_info: dict[tuple[str, str], tuple[frozenset[int], int]] = {}
        area_srlgs: set[int] = set()
        for u, v in graph.edges():
            info = _active_edge_srlgs_and_mult(graph, u, v, area)
            if info is not None:
                edge_info[(u, v)] = info
                area_srlgs |= info[0]
        if not area_srlgs:
            continue

        area_routers = sorted(
            {u for u, _v in edge_info if graph.nodes[u].get("type") == "router"},
            key=node_sort_key,
        )
        for src in area_routers:
            res = spf(graph, src, area)
            dag_succs: dict[str, list[tuple[str, frozenset[int]]]] = {}
            dag_srlgs: set[int] = set()
            for v, preds in res.preds.items():
                for u in preds:
                    fs, _mult = edge_info.get((u, v), (frozenset(), 1))
                    dag_succs.setdefault(u, []).append((v, fs))
                    dag_srlgs |= fs
            if not dag_srlgs:
                continue

            memo: dict[str, int] = {src: 1}
            visiting: set[str] = set()
            ecmp_targets: list[tuple[str, int]] = []
            for dst in sorted(res.dist, key=node_sort_key):
                if dst == src or graph.nodes[dst].get("type") != "router":
                    continue
                ecmp_n = _count_ecmp_paths(dst, res.preds, edge_info, memo, visiting)
                if ecmp_n >= 2:
                    ecmp_targets.append((dst, ecmp_n))
            if not ecmp_targets:
                continue

            shared_by_dst: dict[str, list[int]] = {}
            for srlg_id in sorted(dag_srlgs):
                reachable: set[str] = {src}
                stack = [src]
                while stack:
                    cur = stack.pop()
                    for nxt, fatal in dag_succs.get(cur) or ():
                        if srlg_id in fatal or nxt in reachable:
                            continue
                        reachable.add(nxt)
                        stack.append(nxt)
                for dst, _ecmp_n in ecmp_targets:
                    if dst not in reachable:
                        shared_by_dst.setdefault(dst, []).append(srlg_id)

            for dst, ecmp_n in ecmp_targets:
                shared = shared_by_dst.get(dst)
                if not shared:
                    continue
                key = (src, dst, tuple(shared))
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                srlg_txt = ", ".join(str(s) for s in shared)
                data: dict[str, Any] = {"shared_srlgs": shared, "ecmp_paths": ecmp_n}
                if area is not None:
                    data["area"] = area
                findings.append(
                    Finding(
                        category="route",
                        kind=SRLG_SHARED_RISK,
                        severity=WARNING,
                        router=src,
                        subject=dst,
                        message=(
                            f"{src} -> {dst} has {ecmp_n} ECMP paths sharing SRLG [{srlg_txt}]: "
                            "a single shared-risk failure drops all equal-cost paths"
                        ),
                        hint=(
                            "diverse routing check: separate ECMP links onto different SRLGs/fiber ducts "
                            "or verify backup convergence"
                        ),
                        data=data,
                    )
                )
    return findings


# ================================================================ driver
def correlate(
    graph: nx.DiGraph,
    details: Sequence[SourceDetail] = (),
    previous: nx.DiGraph | None = None,
    seeds: Sequence[SeedResult | dict[str, Any] | Any] = (),
) -> CorrelationReport:
    """Run every cross-check available for the data that was collected.

    Args:
        graph: The current topology (from ``GraphEngine.build_graph``).
        details: What each polled router reported beyond the LSDB (neighbour table, routing table).
        previous: The baseline graph; its saved neighbour snapshot is what flaps are measured against.
        seeds: ``poller.SeedResult``-like objects (``host``, ``status``, ``tags``); lets the area audit
            name the seed behind each area and notice a seed labelled with an area that was never read.

    The area coverage audit needs nothing but the graph, so it always runs; the other checks need
    ``details``.
    """
    report = CorrelationReport()
    report.area_coverage = audit_area_coverage(graph, details, seeds)
    report.findings += report.area_coverage.findings()
    report.findings += asbr_unknown_findings(graph)
    report.findings += max_metric_findings(graph)
    report.findings += srlg_findings(graph)
    if details:
        index = prefix_origins(graph)
        resolver = IpResolver(graph, details)
        for detail in details:
            report.findings += neighbor_findings(graph, detail)
            report.findings += asbr_findings(graph, detail)
            found, check = route_findings(graph, detail, index, resolver)
            report.findings += found
            if detail.routes is not None and detail.router_id:
                report.rib_checks.append(check)
        if previous is not None:
            report.findings += flap_findings(
                graph.graph.get("neighbors") or [],
                previous.graph.get("neighbors"),
                current_polled=graph.graph.get("neighbors_polled"),
                previous_polled=previous.graph.get("neighbors_polled"),
            )
    report.findings.sort(
        key=lambda f: (
            SEVERITY_RANK.get(f.severity, 3),
            f.category,
            f.router,
            f.subject,
        )
    )
    return report


# ============================================================ prefix trace
@dataclass
class TraceResult:
    """How one router reaches a prefix: RIB next hops, then the LSDB shortest path(s) behind them."""

    query: str
    source: str
    prefix: str | None = None  # the matching (longest) prefix
    rib: dict[str, Any] | None = None  # the router's routing-table entry
    origins: list[dict[str, Any]] = field(
        default_factory=list
    )  # who advertises the prefix in the LSDB
    spf_cost: int | None = None
    paths: list[list[str]] = field(
        default_factory=list
    )  # equal-cost shortest paths, node IDs
    #: For an external prefix: one entry per ASBR that advertises it (cost to the ASBR, total cost, selected?).
    externals: list[dict[str, Any]] = field(default_factory=list)
    verdict: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def edges(self) -> set[frozenset]:
        """Node pairs along the paths, for highlighting on the diagram."""
        return {frozenset(p) for path in self.paths for p in pairwise(path)}


def _trace_external(
    result: TraceResult,
    graph: nx.DiGraph,
    source: str,
    origins: list[dict[str, Any]],
    detail: SourceDetail | None,
) -> None:
    """Fill ``result`` for an external prefix: which ASBR ``source`` sends it to, and at what cost.

    The ASBRs are ranked as RFC 2328 section 16.4.1 does: type 1 (E1 / N1) before type 2, a type 1 route by
    its total cost (cost to the ASBR plus the advertised metric), a type 2 route by its advertised metric and
    then by the cost to the ASBR. ASBRs that tie are equal-cost alternatives.
    """
    trees: dict[str | None, SpfResult] = {}

    def tree_for(area: str | None) -> SpfResult:
        if area not in trees:
            trees[area] = spf(graph, source, area)
        return trees[area]

    ranked: list[tuple[tuple[int, int, int], dict[str, Any], SpfResult]] = []
    result.origins = origins
    for origin in origins:
        asbr, kind = origin["node"], origin["metric_type"]
        origin_tree = tree_for(origin.get("area"))
        cost_to = origin_tree.dist.get(asbr)
        type1 = kind in (ROUTE_E1, ROUTE_N1)
        total = (
            None
            if cost_to is None
            else (cost_to + origin["metric"] if type1 else origin["metric"])
        )
        entry = {
            "asbr": asbr,
            "metric": origin["metric"],
            "metric_type": kind,
            "forwarding_address": origin["forwarding_address"],
            "tag": origin["tag"],
            "area": origin["area"],
            "cost_to_asbr": cost_to,
            "total_cost": total,
            "reachable": cost_to is not None,
            "selected": False,
        }
        result.externals.append(entry)
        if cost_to is not None:
            rank = (0, total, cost_to) if type1 else (1, origin["metric"], cost_to)
            ranked.append((rank, entry, origin_tree))
        if origin["forwarding_address"] not in (None, "0.0.0.0", "::"):
            result.notes.append(
                f"{asbr} advertises forwarding address {origin['forwarding_address']}: traffic is sent there, "
                f"so the real cost is the cost to that address; the cost shown is to the ASBR"
            )
    if not ranked:
        result.verdict = "ASBR unreachable in LSDB"
        result.notes.append(
            f"no polled path leads to the ASBR(s) that advertise {result.prefix}: "
            + ", ".join(sorted({o["node"] for o in origins}, key=node_sort_key))
        )
        return
    best_rank = min(rank for rank, _entry, _tree in ranked)
    chosen = [(entry, t) for rank, entry, t in ranked if rank == best_rank]
    for entry, t in chosen:
        entry["selected"] = True
        result.paths += t.paths(entry["asbr"])
    result.paths = result.paths[:8]
    result.spf_cost = chosen[0][0]["total_cost"]
    result.notes.append(
        "external route: the path drawn leads to the ASBR; "
        + (
            "type 1 adds the cost to the ASBR to the metric"
            if best_rank[0] == 0
            else "type 2 ignores the cost to the ASBR except to break ties"
        )
    )
    if result.rib is None:
        collected = detail is not None and detail.routes is not None
        result.verdict = (
            "in LSDB, not in RIB" if collected else "external route in LSDB"
        )
    elif not result.rib.get("active", True):
        result.verdict = "OSPF route overridden in RIB"
    elif result.rib["metric"] is not None and result.rib["metric"] != result.spf_cost:
        result.verdict = "RIB cost differs from SPF"
    else:
        result.verdict = "RIB and LSDB agree"


def trace_prefix(
    graph: nx.DiGraph,
    details: Sequence[SourceDetail],
    target: str,
    source: str | None = None,
) -> TraceResult:
    """Trace how ``source`` (a router ID, or ``details[0]``'s router by default) reaches ``target``.

    ``target`` is an IP address (longest-prefix match, RIB first, then the LSDB) or a prefix.

    Raises:
        ValueError: If ``target`` is not an IP/prefix or ``source`` is not in the topology.
    """
    try:
        query = (
            ipaddress.ip_network(target, strict=False)
            if "/" in target
            else ipaddress.ip_address(target)
        )
    except ValueError as exc:
        raise ValueError(
            f"--trace expects an IP address or a prefix, got {target!r}"
        ) from exc
    detail = (
        next((d for d in details if d.router_id == source), None) if source else None
    )
    if not source:
        detail = next(
            (d for d in details if d.router_id and d.routes is not None), None
        ) or next((d for d in details if d.router_id), None)
        source = detail.router_id if detail else None
    if not source or source not in graph:
        raise ValueError(
            f"source router {source or '(none polled)'} is not in the topology"
        )
    result = TraceResult(query=str(target), source=source)

    def covers(prefix: str) -> bool:
        net = ipaddress.ip_network(prefix, strict=False)
        if net.version != query.version:
            return False
        if isinstance(query, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            return query in net
        return query.subnet_of(net)

    source_areas = set(graph.nodes[source].get("areas") or ())
    rib_best = None
    merged_routes = _merge_rib_routes(detail.routes or ()) if detail else {}
    for route in merged_routes.values():
        if covers(route.cidr) and (
            rib_best is None or route.prefix_length > rib_best.prefix_length
        ):
            rib_best = route
    index = prefix_origins(graph)
    lsdb_best = max(
        (p for p in index if covers(p)),
        key=lambda p: ipaddress.ip_network(p).prefixlen,
        default=None,
    )
    ext_index = {
        prefix: visible
        for prefix, origs in external_origins(graph).items()
        if (
            visible := [
                o
                for o in origs
                if o.get("area") is None or o.get("area") in source_areas
            ]
        )
    }
    ext_best = max(
        (p for p in ext_index if covers(p)),
        key=lambda p: ipaddress.ip_network(p).prefixlen,
        default=None,
    )
    # Longest prefix wins across every kind of route; at equal length an internal route beats an external one.
    internal_len = max(
        rib_best.prefix_length
        if rib_best is not None and rib_best.route_type in INTERNAL_ROUTE_TYPES
        else -1,
        ipaddress.ip_network(lsdb_best).prefixlen if lsdb_best is not None else -1,
    )
    use_external = (
        ext_best is not None and ipaddress.ip_network(ext_best).prefixlen > internal_len
    )

    if use_external:
        result.prefix = ext_best
    elif rib_best is not None and (
        lsdb_best is None
        or rib_best.prefix_length >= ipaddress.ip_network(lsdb_best).prefixlen
    ):
        result.prefix = rib_best.cidr
    else:
        result.prefix = lsdb_best
    if rib_best is not None:
        resolver = IpResolver(graph, details)
        result.rib = {
            "prefix": rib_best.cidr,
            "route_type": rib_best.route_type,
            "metric": rib_best.metric,
            "active": rib_best.active,
            "next_hops": [
                {
                    "ip": h.ip,
                    "interface": h.interface,
                    "router": resolver.resolve(h.ip, source) if h.ip else None,
                }
                for h in rib_best.next_hops
            ],
        }
    elif detail is not None and detail.routes is not None:
        result.notes.append(f"{source} has no OSPF route covering {target}")
    if result.prefix is None:
        result.verdict = "no route"
        result.notes.append(
            "no prefix in the OSPF routing table or the LSDB covers this address"
        )
        return result

    if use_external:
        _trace_external(result, graph, source, ext_index[ext_best], detail)
        return result

    result.origins = index.get(result.prefix, [])
    trees: dict[str | None, SpfResult] = {}
    best: int | None = None
    best_paths: list[list[str]] = []
    hops: set[str] = set()
    for origin in result.origins:
        origin_area = origin.get("area")
        candidates = (
            [origin_area, None]
            if origin_area and origin_area in source_areas
            else [None]
        )
        for area in candidates:
            if area not in trees:
                trees[area] = spf(graph, source, area)
            tree = trees[area]
            cost = _origin_cost(tree, origin)
            if cost is None:
                continue
            if best is None or cost < best:
                best, best_paths, hops = cost, [], set()
            if cost == best:
                best_paths += tree.paths(origin["node"])
                hops |= _first_hop_routers(graph, tree.first_hops[origin["node"]])
            break  # origin area (if shared with source) or the whole graph that reaches it
    result.spf_cost = best
    result.paths = best_paths[:8]

    if best is None:
        result.verdict = "unreachable in LSDB" if result.origins else "not in LSDB"
        if not result.origins:
            result.notes.append(
                "the prefix is not advertised by any Type 1/2 LSA that was read (inter-area or "
                "external routes are not in the data)"
            )
    elif result.rib is None:
        result.verdict = "in LSDB, not in RIB"
    elif not result.rib.get("active", True):
        result.verdict = "OSPF route overridden in RIB"
    else:
        via = {h["router"] for h in result.rib["next_hops"] if h["router"]}
        if result.rib["metric"] is not None and result.rib["metric"] != best:
            result.verdict = "RIB cost differs from SPF"
        elif via and hops and via != hops:
            result.verdict = "RIB next hop differs from SPF"
        else:
            result.verdict = "RIB and LSDB agree"
    return result
