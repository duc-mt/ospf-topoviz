"""
==============================================================================
Module Name:   parser.py
Description:   Source module parser.py.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-10
Version:       1.0.0
License:       MIT
==============================================================================
Usage:         python3 parser.py [options]
Notes:         Requires Python 3.8+
==============================================================================
"""

from __future__ import annotations

import ipaddress
import logging
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from src import network_node_id, node_sort_key
from src.vendors import get_profile
from src.vendors.base import (
    KIND_P2P,
    KIND_STUB,
    KIND_TRANSIT,
    KIND_VIRTUAL,
    ExternalLsa,
    Lsdb,
    NetworkLsa,
    ParserError,
    RouterLsa,
    SourceDetail,
    TeLinkLsa,
    dotted_mask,
    is_max_metric_lsa,
    state_severity,
    valid_lsa_id,
)

__all__ = ["BaseParser", "OSPFParser", "ParserError", "merge_lsdbs"]

logger = logging.getLogger(__name__)

#: Seconds after which an LSA counts as stale. A live router re-originates its LSAs every 30 minutes
#: (LSRefreshTime = 1800 s); the margin covers pacing delays such as Cisco's 240 s LSA-group pacing.
DEFAULT_STALE_AGE = 2400

#: LSAs this old are about to be flushed (MaxAge is 3600 s) and are left out of the topology: RFC 2328
#: section 16 does not use MaxAge LSAs in the routing calculation, and the leftover Network LSA of a
#: Designated Router that has just been replaced sits in the database at exactly this age until it is
#: flushed. Counting it as a live node only produces "stale", "one-way" and "split" false alarms.
DEFAULT_MAXAGE_IGNORE_AGE = 3500

_EDGE_TYPE = {
    KIND_P2P: "point-to-point",
    KIND_TRANSIT: "transit",
    KIND_VIRTUAL: "virtual-link",
}


#: An LSA at this age is being flushed from the domain (RFC 2328, MaxAge).
MAX_LSA_AGE = 3600


def _area_key(area: str) -> str:
    """``"0"`` and ``"0.0.0.0"`` are the same area; some platforms print one form, some the other."""
    text = str(area).strip()
    if text.isdigit():
        try:
            return str(ipaddress.IPv4Address(int(text)))
        except ValueError:
            pass
    return text


def _is_newer(
    candidate: RouterLsa | NetworkLsa | ExternalLsa,
    current: RouterLsa | NetworkLsa | ExternalLsa,
) -> bool:
    """True if ``candidate`` is a more recent instance of the same LSA than ``current``.

    Follows RFC 2328 section 13.1 as far as this data allows: the higher (signed) sequence number wins.
    The checksum is not part of the neutral model, so a tie falls to the age: a MaxAge copy (the LSA is
    being withdrawn) beats a live one, otherwise the younger copy wins. Anything else is "not newer", so
    the first seed listed keeps the LSA.
    """
    if candidate.seq != current.seq:
        if candidate.seq is None:
            return False
        if current.seq is None:
            return True
        return candidate.seq > current.seq
    if candidate.age is None or current.age is None or candidate.age == current.age:
        return False
    if MAX_LSA_AGE in (candidate.age, current.age):
        return candidate.age == MAX_LSA_AGE
    return candidate.age < current.age


def merge_lsdbs(lsdbs: Sequence[Lsdb]) -> Lsdb:
    """Combine the LSDBs read from several seed routers into one.

    Every router sees its own area's Type 1/2 LSAs in full, so seeds in different areas each contribute
    the part the others lack, while seeds in the same area return the same LSAs. An LSA is identified by
    what originated it (router ID, or DR address and router ID) and the area it lives in; when several
    seeds report the same one, the most recent instance is kept (see ``_is_newer``). Instances in different
    areas are different LSAs and are all kept - an ABR legitimately has one router LSA per area. The links
    of two copies are never unioned: that would resurrect links a newer instance has withdrawn.

    External LSAs (Type 5 and Type 7) are merged the same way. A Type 5 LSA is domain-wide, so it is
    identified by ``(advertising router, prefix)``; a Type 7 LSA lives in one NSSA, so its area is part of
    the identity. Seeds that read no external LSAs simply contribute none.

    The result shares its LSA objects with the inputs, which are not modified. ``router_id`` is only set
    when there is a single input (a merged view has no single router).

    Raises:
        ParserError: If ``lsdbs`` is empty, or mixes OSPFv2 (IPv4) and OSPFv3 (IPv6) databases.
    """
    if not lsdbs:
        raise ParserError("Nothing to merge: no LSDB was given")
    versions = sorted({lsdb.ip_version for lsdb in lsdbs})
    if len(versions) > 1:
        raise ParserError(
            "Cannot merge OSPFv2 (IPv4) and OSPFv3 (IPv6) databases into one topology"
        )

    routers: dict[tuple[str, str], RouterLsa] = {}
    networks: dict[tuple[str, str, str], NetworkLsa] = {}
    externals: dict[tuple[str, str], ExternalLsa] = {}
    nssa: dict[tuple[str, str, str], ExternalLsa] = {}
    te_links: dict[tuple[str, str, str, str], TeLinkLsa] = {}
    seen = 0
    for lsdb in lsdbs:
        for lsa in lsdb.router_lsas:
            seen += 1
            area = _area_key(lsa.area)
            key = (lsa.router_id, area)
            current = routers.get(key)
            if current is None or _is_newer(lsa, current):
                routers[key] = lsa if lsa.area == area else replace(lsa, area=area)
        for lsa in lsdb.network_lsas:
            seen += 1
            area = _area_key(lsa.area)
            key = (lsa.address, lsa.dr, area)
            current = networks.get(key)
            if current is None or _is_newer(lsa, current):
                networks[key] = lsa if lsa.area == area else replace(lsa, area=area)
        for lsa in lsdb.external_lsas:
            seen += 1
            current = externals.get((lsa.adv_router, lsa.prefix))
            if current is None or _is_newer(lsa, current):
                externals[(lsa.adv_router, lsa.prefix)] = lsa
        for lsa in lsdb.nssa_lsas:
            seen += 1
            area = _area_key(lsa.area) if lsa.area is not None else ""
            key = (lsa.adv_router, lsa.prefix, area)
            current = nssa.get(key)
            if current is None or _is_newer(lsa, current):
                nssa[key] = lsa if lsa.area in (None, area) else replace(lsa, area=area)
        for lsa in lsdb.te_lsas:
            seen += 1
            area = _area_key(lsa.area)
            key = (lsa.adv_router, area, lsa.link_id, lsa.local_ip or "")
            current = te_links.get(key)
            if current is None or _is_newer(lsa, current):
                te_links[key] = lsa if lsa.area == area else replace(lsa, area=area)

    merged = Lsdb(
        router_lsas=list(routers.values()),
        network_lsas=list(networks.values()),
        process_ids=sorted({pid for lsdb in lsdbs for pid in lsdb.process_ids}),
        router_id=lsdbs[0].router_id if len(lsdbs) == 1 else None,
        external_lsas=list(externals.values()),
        nssa_lsas=list(nssa.values()),
        te_lsas=list(te_links.values()),
        ip_version=versions[0],
    )
    kept = (
        len(merged.router_lsas)
        + len(merged.network_lsas)
        + len(merged.external_lsas)
        + len(merged.nssa_lsas)
        + len(merged.te_lsas)
    )
    logger.info(
        "Merged %d LSDB(s): %d router + %d network + %d external (Type 5) + %d NSSA (Type 7) LSAs "
        "(%d duplicate(s) collapsed)",
        len(lsdbs),
        len(merged.router_lsas),
        len(merged.network_lsas),
        len(merged.external_lsas),
        len(merged.nssa_lsas),
        seen - kept,
    )
    return merged


class BaseParser(ABC):
    """Interface for parsers; keeps the pipeline independent of the vendor."""

    @abstractmethod
    def parse(self, raw_router: str, raw_network: str) -> dict[str, Any]:
        """Return the standardized ``{"metadata", "nodes", "edges"}`` dictionary."""


class OSPFParser(BaseParser):
    """Parse Type 1 (router) and Type 2 (network) LSAs for any registered platform."""

    def __init__(
        self, device_type: str = "cisco_ios", process_id: int | str | None = None
    ) -> None:
        """
        Args:
            device_type: Netmiko-style device type; selects the platform adapter.
            process_id: Only keep this OSPF process/instance (``None`` keeps all of them).

        Raises:
            UnsupportedVendorError: If the device type is not registered.
            ParserError: If the adapter's dependencies (e.g. Genie) are missing.
        """
        self.device_type = device_type
        self.process_id = None if process_id is None else str(process_id)
        self.profile = get_profile(device_type)
        self.adapter = self.profile.adapter_factory()
        if self.process_id is not None and not self.adapter.filters_by_process:
            logger.warning(
                "%s: ospf_process_id '%s' cannot be applied and is ignored",
                self.profile.description,
                self.process_id,
            )

    # ------------------------------------------------------------------- parse
    def parse_neighbors(self, raw_neighbors: str):
        """Parse a neighbour table; ``None`` if this platform has no neighbour parser."""
        return self.adapter.parse_neighbors(raw_neighbors, self.process_id)

    def parse_routes(self, raw_routes: str):
        """Parse an OSPF routing table into ``OSPFRoute`` records; ``None`` if this platform has no parser."""
        return self.adapter.parse_routes(raw_routes, self.process_id)

    def parse_external(
        self, raw_external: str = "", raw_nssa: str = ""
    ) -> tuple[list[ExternalLsa], list[ExternalLsa]]:
        """Parse the AS-External (Type 5) and NSSA-External (Type 7) outputs into ``(type5, type7)``.

        Empty text yields empty lists, and so does a platform without an external-LSA parser.
        """
        if not (raw_external.strip() or raw_nssa.strip()):
            return [], []
        return self.adapter.parse_external(raw_external, raw_nssa, self.process_id)

    def parse_opaque_te(self, raw_opaque: str = "") -> list[TeLinkLsa]:
        """Parse Type 10 Opaque Area TE Link LSAs; empty or unsupported yields ``[]``."""
        if not raw_opaque or not raw_opaque.strip():
            return []
        return self.adapter.parse_opaque_te(raw_opaque, self.process_id)

    def parse_lsdb(
        self,
        raw_router: str,
        raw_network: str = "",
        raw_external: str = "",
        raw_nssa: str = "",
        raw_opaque_te: str = "",
    ) -> Lsdb:
        """Parse raw router and network text (and optional external / opaque TE LSA text) into a neutral Lsdb model.

        External and TE LSAs are extra detail: text that cannot be read is logged and left out, it never
        fails the parse of the router and network LSAs.
        """
        lsdb = self.adapter.parse(raw_router, raw_network, self.process_id)
        if not lsdb.router_lsas:
            hint = ""
            if self.process_id is not None:
                hint = f" for OSPF process {self.process_id} (process IDs in output: {lsdb.process_ids or 'none'})"
            raise ParserError(f"No router (Type 1) LSAs found{hint}")
        try:
            lsdb.external_lsas, lsdb.nssa_lsas = self.parse_external(
                raw_external, raw_nssa
            )
        except ParserError as exc:
            logger.warning("External LSAs ignored: %s", exc)
        try:
            lsdb.te_lsas = self.parse_opaque_te(raw_opaque_te)
        except ParserError as exc:
            logger.warning("Opaque TE LSAs ignored: %s", exc)
        return lsdb

    def parse(
        self,
        raw_router: str,
        raw_network: str = "",
        raw_external: str = "",
        raw_nssa: str = "",
        raw_opaque_te: str = "",
    ) -> dict[str, Any]:
        """Parse raw LSDB text into the standardized topology dictionary.

        Raises:
            ParserError: If the platform parser fails or the output holds no router LSAs.
        """
        lsdb = self.parse_lsdb(
            raw_router, raw_network, raw_external, raw_nssa, raw_opaque_te
        )
        return self.build_topology(lsdb, {"device_type": self.device_type})

    @classmethod
    def build_topology(
        cls,
        lsdb: Lsdb,
        metadata: dict[str, Any] | None = None,
        details: Sequence[SourceDetail] | None = None,
        stale_age: int = DEFAULT_STALE_AGE,
        maxage_age: int = DEFAULT_MAXAGE_IGNORE_AGE,
    ) -> dict[str, Any]:
        """Flatten a (possibly merged) neutral LSA model into nodes and edges.

        Besides the topology itself this records how far the data can be trusted:

        * ``lsa_age`` / ``stale`` on nodes whose LSA has not been refreshed for ``stale_age`` seconds
        * ``abr`` / ``asbr`` on routers that say they are area border / AS boundary routers
        * ``is_asbr`` and ``externals`` on routers that originate Type 5 / Type 7 LSAs: the prefixes they inject
          into OSPF. These stay attributes of the router - they add no node or link, so the shortest-path
          calculation over the topology is not touched.
        * ``link_state`` (``one-way`` / ``unverified``) on links the far end does not advertise back
        * ``interface`` on links, and ``adjacency_issues`` in the metadata, from neighbour tables

        Args:
            lsdb: The model to flatten.
            metadata: Extra entries for the result's ``metadata`` block (device type, sources, ...).
            details: Per-router neighbour tables (see ``SourceDetail``).
            stale_age: Age in seconds from which an LSA counts as stale (0 switches the check off).
            maxage_age: Age in seconds from which an LSA counts as being flushed and is ignored altogether
                (0 switches the filter off). The links and attachments that point at such an LSA are
                ignored with it, as OSPF's own SPF does. What was left out is listed in the metadata
                (``flushing_lsas``) so it can be shown as information.
        """
        router_lsas, network_lsas, flushing, dead_nets, dead_routers = (
            cls._split_flushing(lsdb, maxage_age)
        )
        nodes: dict[str, dict] = {}
        edges: dict[tuple[str, str], dict] = {}
        described: set[tuple[str, str]] = (
            set()
        )  # (node ID, area) pairs that have an LSA of their own

        # Type 1: routers and the links they advertise.
        for lsa in router_lsas:
            rid = valid_lsa_id(lsa.router_id)
            if not rid:
                logger.debug(
                    "Skipping router LSA with invalid router_id %r", lsa.router_id
                )
                continue
            area = _area_key(lsa.area)
            cls._upsert_node(nodes, rid, "router", area, resolved=True)
            node = nodes[rid]
            described.add((rid, area))
            if lsa.abr:
                node["abr"] = True
            if lsa.asbr:
                node["asbr"] = True
            if is_max_metric_lsa(lsa):
                node["max_metric"] = True
                node.setdefault("max_metric_areas", set()).add(area)
            cls._note_age(node, lsa.age)
            for link in lsa.links:
                if cls._points_at_flushing(link, area, dead_nets, dead_routers):
                    continue
                if link.kind == KIND_STUB:
                    cls._note_stub(node, link, area)
                cls._add_router_link(nodes, edges, rid, link, area)

        # Type 2: transit networks (the DR originates one per segment).
        for lsa in network_lsas:
            addr = valid_lsa_id(lsa.address)
            if not addr:
                logger.debug(
                    "Skipping network LSA with invalid address %r", lsa.address
                )
                continue
            area = _area_key(lsa.area)
            mask = dotted_mask(lsa.mask)
            net_id = network_node_id(addr)
            cls._upsert_node(
                nodes,
                net_id,
                "network",
                area,
                resolved=True,
                address=addr,
                dr=valid_lsa_id(lsa.dr),
                mask=mask,
                prefix=cls._prefix(addr, mask),
            )
            described.add((net_id, area))
            cls._note_age(nodes[net_id], lsa.age)
            for raw_attached in lsa.attached:
                attached = valid_lsa_id(raw_attached)
                if not attached or (attached, area) in dead_routers:
                    continue
                cls._upsert_node(nodes, attached, "router", area)
                cls._add_edge(edges, net_id, attached, 0, "attachment", area)

        external_counts = cls._attach_externals(nodes, lsdb, maxage_age)
        te_count = cls._attach_te(edges, lsdb, maxage_age)

        unresolved = sorted(n["id"] for n in nodes.values() if not n["resolved"])
        if unresolved:
            logger.info(
                "%d node(s) referenced but not described by an LSA in this database: %s",
                len(unresolved),
                ", ".join(unresolved),
            )

        stale: list[str] = []
        if stale_age:
            for node in nodes.values():
                if node.get("lsa_age") is not None and node["lsa_age"] >= stale_age:
                    node["stale"] = True
                    stale.append(node["id"])
        one_way, unverified = cls._check_two_way(nodes, edges, described)
        issues = cls._apply_details(nodes, edges, list(details or []))

        for node in nodes.values():
            node["areas"] = sorted(node["areas"])
            if "max_metric_areas" in node:
                node["max_metric_areas"] = sorted(node["max_metric_areas"])
            if "prefixes" in node:
                node["prefixes"].sort(key=lambda e: (e["prefix"], e["area"]))
            if "externals" in node:
                node["externals"].sort(key=lambda e: (e["prefix"], e["metric_type"]))
        meta = {
            "device_type": cls.__name__,
            "ospf_process_ids": lsdb.process_ids,
            "areas": sorted({a for n in nodes.values() for a in n["areas"]}),
            "router_lsas": len(router_lsas),
            "network_lsas": len(network_lsas),
            "parsed_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "stale_lsa_age": stale_age,
            "maxage_ignore_age": maxage_age,
            "flushing_lsas": flushing,
            "stale_nodes": sorted(stale, key=node_sort_key),
            "one_way_links": one_way,
            "unverified_links": unverified,
            "adjacency_issues": issues,
            "ip_version": lsdb.ip_version,
        }
        if external_counts["type5"] or external_counts["type7"]:
            meta.update(
                external_lsas=external_counts["type5"],
                nssa_lsas=external_counts["type7"],
                external_unattached=external_counts["unattached"],
            )
        if te_count:
            meta["te_lsas"] = te_count
        snapshot = cls._neighbor_snapshot(details)
        if snapshot:
            meta["neighbors"] = snapshot
        polled_neighbors = sorted(
            {d.router_id for d in (details or ()) if d.router_id and d.neighbors_known},
            key=node_sort_key,
        )
        if polled_neighbors:
            meta["neighbors_polled"] = polled_neighbors
        meta.update(metadata or {})
        return {
            "metadata": meta,
            "nodes": [nodes[k] for k in sorted(nodes, key=node_sort_key)],
            "edges": [
                edges[k]
                for k in sorted(
                    edges, key=lambda e: (node_sort_key(e[0]), node_sort_key(e[1]))
                )
            ],
        }

    @staticmethod
    def _attach_externals(
        nodes: dict[str, dict], lsdb: Lsdb, limit: int
    ) -> dict[str, Any]:
        """Record the external prefixes on the router that originates them and flag it ``is_asbr``.

        LSAs at age ``limit`` or more are being flushed and are skipped, like the router and network LSAs.
        An external LSA whose advertising router is not a router of this topology (it was never polled, or
        its router LSA is gone) cannot be tied to a node: it is counted and its router listed under
        ``unattached`` instead of inventing a node that no Type 1 LSA describes.
        """
        counts: dict[str, Any] = {"type5": 0, "type7": 0, "unattached": []}
        unattached: set[str] = set()
        for key, lsas in (("type5", lsdb.external_lsas), ("type7", lsdb.nssa_lsas)):
            for lsa in sorted(
                lsas, key=lambda x: (node_sort_key(x.adv_router), x.prefix)
            ):
                if limit and lsa.age is not None and lsa.age >= limit:
                    continue
                counts[key] += 1
                node = nodes.get(lsa.adv_router)
                if node is None or node["type"] != "router":
                    unattached.add(lsa.adv_router)
                    continue
                node["is_asbr"] = True
                node.setdefault("externals", []).append(
                    {
                        "prefix": lsa.prefix,
                        "metric": lsa.metric,
                        "metric_type": lsa.metric_type,
                        "forwarding_address": lsa.forwarding_address,
                        "tag": lsa.tag,
                        "area": _area_key(lsa.area) if lsa.area is not None else None,
                        "age": lsa.age,
                    }
                )
        counts["unattached"] = sorted(unattached, key=node_sort_key)
        return counts

    @staticmethod
    def _attach_te(edges: dict[tuple[str, str], dict], lsdb: Lsdb, limit: int) -> int:
        """Attach Type 10 Opaque Area TE & SRLG metadata onto matching edges and parallel links."""
        attached = 0
        for lsa in lsdb.te_lsas:
            if limit and lsa.age is not None and lsa.age >= limit:
                continue
            target = (
                lsa.link_id
                if (lsa.adv_router, lsa.link_id) in edges
                else network_node_id(lsa.link_id)
            )
            edge = edges.get((lsa.adv_router, target))
            if edge is None:
                continue
            te_payload = {
                "te_metric": lsa.te_metric,
                "max_bw_bps": lsa.max_bw_bps,
                "max_reservable_bw_bps": lsa.max_reservable_bw_bps,
                "unreserved_bw_bps": list(lsa.unreserved_bw_bps),
                "admin_groups": lsa.admin_groups,
                "srlgs": list(lsa.srlgs),
                "local_ip": lsa.local_ip,
                "remote_ip": lsa.remote_ip,
            }
            parallels = edge.get("parallel_links") or ()
            if lsa.local_ip and parallels:
                if edge.get("interface_address") == lsa.local_ip and (
                    edge.get("area") in (None, lsa.area)
                ):
                    edge["te"] = te_payload
                else:
                    matched_parallel = False
                    fallback_parallel = None
                    for p in parallels:
                        if p.get("interface_address") == lsa.local_ip:
                            p_area = p.get("area")
                            if p_area == lsa.area:
                                p["te"] = te_payload
                                matched_parallel = True
                                break
                            if p_area is None and fallback_parallel is None:
                                fallback_parallel = p
                    if not matched_parallel and fallback_parallel is not None:
                        fallback_parallel["te"] = te_payload
                        matched_parallel = True
                    if not matched_parallel and (
                        edge.get("interface_address") == lsa.local_ip
                        or "te" not in edge
                    ):
                        edge["te"] = te_payload
            else:
                edge["te"] = te_payload
            attached += 1
        return attached

    @classmethod
    def _split_flushing(
        cls, lsdb: Lsdb, limit: int
    ) -> tuple[
        list[RouterLsa],
        list[NetworkLsa],
        list[dict],
        set[tuple[str, str]],
        set[tuple[str, str]],
    ]:
        """Separate the LSAs that are about to be flushed (age ``limit`` or more) from the live ones.

        Returns the live router and network LSAs, a description of what was left out, the Network
        LSAs ``(node ID, area)`` and the router LSAs ``(router ID, area)`` that have *no* live copy
        left in that area (links and attachments to them in that area are ignored too, just as SPF
        ignores links to a MaxAge LSA).
        """
        if not limit:
            return lsdb.router_lsas, lsdb.network_lsas, [], set(), set()

        def expiring(lsa) -> bool:
            return lsa.age is not None and lsa.age >= limit

        live_r = [lsa for lsa in lsdb.router_lsas if not expiring(lsa)]
        live_n = [lsa for lsa in lsdb.network_lsas if not expiring(lsa)]
        live_routers = {(lsa.router_id, _area_key(lsa.area)) for lsa in live_r}
        live_nets = {
            (network_node_id(lsa.address), _area_key(lsa.area)) for lsa in live_n
        }
        left_out: list[dict] = []
        dead_routers: set[tuple[str, str]] = set()
        dead_nets: set[tuple[str, str]] = set()
        for lsa in lsdb.router_lsas:
            if not expiring(lsa):
                continue
            rid = valid_lsa_id(lsa.router_id)
            if not rid:
                continue
            area = _area_key(lsa.area)
            prefixes = sorted(
                {
                    p
                    for link in lsa.links
                    if link.kind == KIND_STUB
                    and (p := cls._prefix(link.link_id, dotted_mask(link.link_data)))
                }
            )
            left_out.append(
                {
                    "type": "router",
                    "id": rid,
                    "area": area,
                    "age": lsa.age,
                    "prefixes": prefixes,
                }
            )
            key = (rid, area)
            if key not in live_routers:
                dead_routers.add(key)
        for lsa in lsdb.network_lsas:
            if not expiring(lsa):
                continue
            addr = valid_lsa_id(lsa.address)
            if not addr:
                continue
            area = _area_key(lsa.area)
            key = (network_node_id(addr), area)
            prefix = cls._prefix(addr, dotted_mask(lsa.mask))
            left_out.append(
                {
                    "type": "network",
                    "id": key[0],
                    "area": area,
                    "age": lsa.age,
                    "dr": valid_lsa_id(lsa.dr),
                    "prefixes": [prefix] if prefix else [],
                }
            )
            if key not in live_nets:
                dead_nets.add(key)
        left_out.sort(key=lambda e: (e["type"], node_sort_key(e["id"]), e["area"]))
        if left_out:
            logger.info(
                "Ignoring %d LSA(s) at age >= %d s (being flushed from the database)",
                len(left_out),
                limit,
            )
            for entry in left_out:
                logger.debug(
                    "  ignored %s LSA %s (area %s, age %s s)",
                    entry["type"],
                    entry["id"],
                    entry["area"],
                    entry["age"],
                )
        return live_r, live_n, left_out, dead_nets, dead_routers

    @staticmethod
    def _points_at_flushing(
        link,
        area: str,
        dead_nets: set[tuple[str, str]],
        dead_routers: set[tuple[str, str]],
    ) -> bool:
        """True if a router's link leads to an LSA that is being flushed (OSPF's SPF skips such links)."""
        if link.kind == KIND_TRANSIT:
            return (network_node_id(link.link_id), area) in dead_nets
        if link.kind in (KIND_P2P, KIND_VIRTUAL):
            return (link.link_id, area) in dead_routers
        return False

    def _build(self, lsdb: Lsdb) -> dict[str, Any]:
        """Flatten the neutral LSA model into nodes and edges (backward compatibility)."""
        return self.build_topology(lsdb, {"device_type": self.device_type})

    @staticmethod
    def _note_age(node: dict, age: int | None) -> None:
        """Keep the oldest LSA age of a node so a stale LSA in one area is not masked by a fresher LSA in another."""
        if age is not None:
            node["lsa_age"] = (
                age if "lsa_age" not in node else max(node["lsa_age"], age)
            )

    @staticmethod
    def _check_two_way(
        nodes: dict, edges: dict, described: set[tuple[str, str]]
    ) -> tuple[int, int]:
        """Mark links the far end does not advertise back (OSPF's SPF ignores such links).

        A missing reverse link is only evidence of a problem if the far end *has* an LSA in the same
        area; otherwise (area not polled, router not seen) the link is merely ``unverified``.
        Returns ``(one-way link count, unverified link count)``.
        """
        one_way: set[frozenset] = set()
        unverified: set[frozenset] = set()
        for (source, target), edge in edges.items():
            if (target, source) in edges:
                continue
            if (target, edge["area"]) in described:
                edge["link_state"] = "one-way"
                one_way.add(frozenset((source, target)))
            else:
                edge["link_state"] = "unverified"
                unverified.add(frozenset((source, target)))
        return len(one_way), len(unverified)

    @staticmethod
    def _is_adjacency_problem(neighbor) -> bool:
        """Anything short of Full is a problem, except 2-Way between two DROthers (that is normal)."""
        return neighbor.state != "Full" and not (
            neighbor.state == "2-Way" and neighbor.role == "DROther"
        )

    @staticmethod
    def _match_neighbor_link(
        nodes: dict,
        edges: dict,
        router: str,
        segments: list[str],
        nbr,
    ) -> tuple[str, str] | None:
        """Match a neighbor entry to its outgoing edge, using subnet containment for shared segments."""
        addr = None
        if nbr.address:
            try:
                addr = ipaddress.ip_address(nbr.address)
            except ValueError:
                addr = None
        if addr is not None:
            best_seg: str | None = None
            best_len = -1
            for seg in segments:
                if (seg, nbr.router_id) not in edges:
                    continue
                prefix = nodes[seg].get("prefix")
                if not prefix:
                    continue
                try:
                    net = ipaddress.ip_network(prefix, strict=False)
                except ValueError:
                    continue
                if (
                    net.version == addr.version
                    and addr in net
                    and net.prefixlen > best_len
                ):
                    best_len = net.prefixlen
                    best_seg = seg
            if best_seg is not None:
                return (router, best_seg)
        if (router, nbr.router_id) in edges and nodes[nbr.router_id][
            "type"
        ] == "router":
            return (router, nbr.router_id)
        return next(
            ((router, seg) for seg in segments if (seg, nbr.router_id) in edges),
            None,
        )

    @classmethod
    def _apply_details(
        cls, nodes: dict, edges: dict, details: list[SourceDetail]
    ) -> list[dict]:
        """Use each router's own neighbour table: name the interface of every link, list unhealthy adjacencies."""
        issues: list[dict] = []
        for detail in details:
            router = detail.router_id
            if not router or router not in nodes:
                if detail.neighbors:
                    logger.warning(
                        "%s: cannot tell which node in the topology this router is (router ID %s); "
                        "its neighbour table is ignored",
                        detail.name,
                        router or "unknown",
                    )
                continue
            segments = [
                b for (a, b) in edges if a == router and nodes[b]["type"] == "network"
            ]
            for nbr in detail.neighbors:
                link = cls._match_neighbor_link(nodes, edges, router, segments, nbr)
                if nbr.interface and link is not None:
                    edges[link].setdefault("interface", nbr.interface)
                # Colour the link by its adjacency; on a shared segment the worst neighbour decides.
                if link is not None:
                    current = edges[link].get("nbr_state")
                    if current is None or state_severity(nbr.state) > state_severity(
                        current
                    ):
                        edges[link]["nbr_state"] = nbr.state
                if cls._is_adjacency_problem(nbr):
                    issues.append(
                        {
                            "router": router,
                            "neighbor": nbr.router_id,
                            "state": nbr.state,
                            "role": nbr.role,
                            "interface": nbr.interface,
                            "address": nbr.address,
                            "source": detail.name,
                            "in_lsdb": nbr.router_id in nodes
                            and nodes[nbr.router_id]["resolved"],
                        }
                    )
        return issues

    @classmethod
    def _note_stub(cls, node: dict, link, area: str) -> None:
        """Remember a prefix a router advertises as a stub network (what its routing-table entry will be checked against)."""
        prefix = cls._prefix(link.link_id, dotted_mask(link.link_data))
        if prefix is None or link.metric is None:
            return
        entry = {"prefix": prefix, "metric": link.metric, "area": area}
        stubs = node.setdefault("prefixes", [])
        if entry not in stubs:
            stubs.append(entry)

    @staticmethod
    def _neighbor_snapshot(details: Sequence[SourceDetail] | None) -> list[dict]:
        """Every polled neighbour-table row as a plain dict, kept in the state file to spot flaps between runs."""
        rows = []
        for detail in details or ():
            if not detail.router_id:
                continue
            for nbr in detail.neighbors:
                rows.append(
                    {
                        "router": detail.router_id,
                        "neighbor": nbr.router_id,
                        "state": nbr.state,
                        "role": nbr.role,
                        "interface": nbr.interface,
                        "address": nbr.address,
                        "priority": nbr.priority,
                        "dead_time": nbr.dead_time,
                        "source": detail.name,
                    }
                )
        rows.sort(
            key=lambda r: (
                node_sort_key(r["router"]),
                node_sort_key(r["neighbor"]),
                r["interface"] or "",
            )
        )
        return rows

    @classmethod
    def _add_router_link(cls, nodes, edges, router_id: str, link, area: str) -> None:
        """Translate one Type 1 link into a node (if needed) and a directed edge."""
        if link.kind == KIND_STUB or link.kind not in _EDGE_TYPE:
            return
        link_id = valid_lsa_id(link.link_id)
        if not link_id:
            logger.debug(
                "Router %s: %s link has invalid link_id %r; skipped",
                router_id,
                link.kind,
                link.link_id,
            )
            return
        if link.metric is None:
            logger.warning(
                "Router %s: %s link %s has no usable metric; skipped",
                router_id,
                link.kind,
                link_id,
            )
            return
        if link.kind == KIND_TRANSIT:
            # link_id is the DR's interface address -> the network node.
            target = network_node_id(link_id)
            cls._upsert_node(nodes, target, "network", area, address=link_id)
        else:
            # link_id is the neighbor's router ID.
            target = link_id
            cls._upsert_node(nodes, target, "router", area)
        cls._add_edge(
            edges,
            router_id,
            target,
            link.metric,
            _EDGE_TYPE[link.kind],
            area,
            interface_address=link.link_data,
        )

    @staticmethod
    def _prefix(address: str, mask: str | None) -> str | None:
        try:
            return str(ipaddress.ip_interface(f"{address}/{mask}").network)
        except ValueError:
            return None

    @staticmethod
    def _upsert_node(
        nodes: dict[str, dict],
        node_id: str,
        node_type: str,
        area: str,
        resolved: bool = False,
        **attrs: Any,
    ) -> None:
        """Create a node or merge more information into an existing one."""
        node = nodes.setdefault(
            node_id,
            {"id": node_id, "type": node_type, "areas": set(), "resolved": False},
        )
        node["areas"].add(area)
        if resolved:
            node["resolved"] = True
        node.update({k: v for k, v in attrs.items() if v is not None})

    @staticmethod
    def _note_parallel(kept: dict, other: dict) -> None:
        """Remember ``other`` as one more link in parallel with ``kept`` (the one that is drawn).

        Only a link with a distinct ``(area, interface_address)`` counts: the same link seen twice
        (an LSA read twice) must not inflate the count, and a same-area link with no address cannot
        be told apart from the one kept. Distinct-area links are kept even when unnumbered. The
        extra links are listed under ``parallel_links`` so a drawing can show ``[2x]`` and break it
        down.
        """
        seen: set[tuple[str | None, str | None]] = {
            (kept.get("area"), kept.get("interface_address"))
        }
        seen.update(
            (item.get("area") or kept.get("area"), item.get("interface_address"))
            for item in kept.get("parallel_links") or ()
        )
        entry: dict[str, Any] = {
            "metric": other["metric"],
            "area": other.get("area"),
            "link_type": other.get("link_type"),
        }
        if other.get("interface_address"):
            entry["interface_address"] = other["interface_address"]
        for item in [entry, *(other.pop("parallel_links", None) or ())]:
            item_area = item.get("area") or other.get("area")
            item = {
                **item,
                "area": item_area,
                "link_type": item.get("link_type") or other.get("link_type"),
            }
            address = item.get("interface_address")
            key = (item_area, address)
            same_area = item_area == kept.get("area")
            if (same_area and (not address or not kept.get("interface_address"))) or (
                key in seen
            ):
                continue
            seen.add(key)
            kept.setdefault("parallel_links", []).append(item)

    @staticmethod
    def _add_edge(
        edges: dict[tuple[str, str], dict],
        source: str,
        target: str,
        metric: int | None,
        link_type: str,
        area: str,
        interface_address: str | None = None,
    ) -> None:
        """Add a directed edge; parallel links between the same pair keep the lowest metric.

        The others are remembered under ``parallel_links`` (see ``_note_parallel``) so a drawing can
        still tell that the pair is joined by more than one link.

        ``interface_address`` is the source router's own interface address on the link
        (omitted for network -> router attachments, which have none).

        A ``None`` metric is silently skipped — the caller (``_add_router_link``) already
        warns about it; this guard just prevents a ``TypeError`` if the check is ever bypassed.
        """
        if metric is None:
            return
        record = {
            "source": source,
            "target": target,
            "metric": metric,
            "link_type": link_type,
            "area": area,
        }
        if interface_address:
            record["interface_address"] = interface_address
        existing = edges.get((source, target))
        if existing is None:
            edges[(source, target)] = record
        elif metric < existing["metric"]:
            if link_type != "attachment":
                OSPFParser._note_parallel(record, existing)
            logger.debug(
                "Parallel link %s -> %s: replacing metric %s (area %s) with lower metric %s (area %s)",
                source,
                target,
                existing["metric"],
                existing["area"],
                metric,
                area,
            )
            edges[(source, target)] = record
        else:
            logger.debug(
                "Parallel link %s -> %s: keeping existing metric %s, discarding metric %s",
                source,
                target,
                existing["metric"],
                metric,
            )
            if link_type != "attachment":
                OSPFParser._note_parallel(existing, record)
