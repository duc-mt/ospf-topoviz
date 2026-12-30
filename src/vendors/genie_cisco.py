"""
==============================================================================
Module Name:   genie_cisco.py
Description:   Source module genie_cisco.py.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-10
Version:       1.0.0
License:       MIT
==============================================================================
Usage:         python3 genie_cisco.py [options]
Notes:         Requires Python 3.8+
==============================================================================
"""

from __future__ import annotations

import importlib
import logging
import re
from typing import Any

from src.vendors.base import (
    ExternalLsa,
    LinkRecord,
    Lsdb,
    LsdbAdapter,
    NeighborRecord,
    NetworkLsa,
    ParserError,
    RouterLsa,
    TeLinkLsa,
    dotted_area,
    link_kind,
    normalize_state,
    parse_dead_time,
    role_from_dr,
    parse_seq,
    valid_lsa_id,
)

logger = logging.getLogger(__name__)


_HEADER = re.compile(r"OSPF Router with ID\s*\(([\d.]+)\)(.*)")
_PROCESS = re.compile(r"\((?:Process|Instance) ID\s+([^)\s]+)\)")
_VRF = re.compile(r"\(VRF\s+([^)\s]+)\)")

LSA_TYPE_ROUTER = 1
LSA_TYPE_NETWORK = 2
DEFAULT_VRF = "default"


class GenieCiscoAdapter(LsdbAdapter):
    """Parse Type 1/2 LSAs with a pair of Genie parser classes."""

    filters_by_process = True

    def __init__(
        self,
        module: str,
        router_cls: str,
        network_cls: str,
        neighbor: tuple[str, str] | None = None,
        route_format: str | None = None,
        external_text: bool = False,
    ) -> None:
        """
        Args:
            module: Dotted path of the Genie module, e.g. ``genie.libs.parser.iosxe.show_ospf_database``.
            router_cls: Genie parser class for the router-LSA command.
            network_cls: Genie parser class for the network-LSA command.
            neighbor: ``(module, class)`` of the Genie neighbour-table parser (``None`` = not supported); it
                often lives in a different Genie module than the database parsers.
            route_format: Which routing-table layout ``parse_routes`` understands (``None`` = none).
            external_text: Read Type 5 / Type 7 LSAs with the Cisco-style text parser (IOS / IOS-XE print them
                in the format that parser knows); ``False`` = this platform's external LSAs are not collected.

        Raises:
            ParserError: If pyATS/Genie is not installed.
        """
        try:
            parsers = importlib.import_module(module)  # slow import, hence done lazily
            from genie.metaparser.util.exceptions import SchemaEmptyParserError
        except ImportError as exc:
            raise ParserError(
                "Cisco pyATS/Genie is not installed. Run: pip install 'pyats[library]'"
            ) from exc
        self._router_parser = getattr(parsers, router_cls)
        self._network_parser = getattr(parsers, network_cls)
        self._neighbor_parser = (
            getattr(importlib.import_module(neighbor[0]), neighbor[1])
            if neighbor
            else None
        )
        self.route_format = route_format
        self._empty_exc = SchemaEmptyParserError
        self._external_text = None
        if external_text:
            from src.vendors.cisco_style import CiscoStyleTextAdapter

            self._external_text = CiscoStyleTextAdapter("Cisco IOS / IOS-XE")

    def parse_external(
        self, raw_external: str, raw_nssa: str, process_id: str | None
    ) -> tuple[list[ExternalLsa], list[ExternalLsa]]:
        """Type 5 / Type 7 LSAs (IOS / IOS-XE only; every other Genie platform returns none)."""
        if self._external_text is None:
            return [], []
        return self._external_text.parse_external(raw_external, raw_nssa, process_id)

    def parse_opaque_te(
        self, raw_opaque: str, process_id: str | None
    ) -> list[TeLinkLsa]:
        """Parse Type 10 Opaque Area TE Link LSAs via the Cisco-style text TE parser."""
        from src.vendors.cisco_style import parse_cisco_style_opaque_te

        return parse_cisco_style_opaque_te(raw_opaque, process_id)

    # ------------------------------------------------------------------ Genie
    def _genie(
        self, parser_cls: type, raw: str, name: str, allow_empty: bool = False
    ) -> dict:
        """Run one Genie parser against raw text (no live device needed)."""
        if not raw or not raw.strip():
            if allow_empty:
                return {}
            raise ParserError(f"The {name} LSDB output is empty")
        try:
            return parser_cls(device=None).parse(output=raw)
        except self._empty_exc as exc:
            if allow_empty:
                logger.debug("Genie found no %s LSAs", name)
                return {}
            raise ParserError(f"Genie found no {name} LSAs in the output") from exc
        except Exception as exc:  # Genie raises assorted schema/regex errors
            raise ParserError(
                f"Genie failed to parse the {name} LSDB output: {exc!r}"
            ) from exc

    def parse(self, raw_router: str, raw_network: str, process_id: str | None) -> Lsdb:
        router_data = self._genie(self._router_parser, raw_router, "router")
        network_data = self._genie(
            self._network_parser, raw_network, "network", allow_empty=True
        )
        lsdb = self.from_genie(router_data, network_data, process_id)
        lsdb.router_id = self._own_router_id(raw_router, process_id)
        return lsdb

    @staticmethod
    def _own_router_id(raw: str, process_id: str | None) -> str | None:
        """Router ID from the 'OSPF Router with ID (x) (Process ID n)' banner (Genie does not expose it)."""
        fallback: str | None = None
        for line in (raw or "").splitlines():
            m = _HEADER.search(line)
            if not m:
                continue
            rid, rest = m.group(1), m.group(2)
            v = _VRF.search(rest)
            vrf = v.group(1) if v else None
            if vrf is not None and vrf != DEFAULT_VRF:
                continue
            p = _PROCESS.search(rest)
            pid = p.group(1) if p else None
            if process_id is None:
                return rid
            if pid == process_id:
                return rid
            if pid is None and fallback is None:
                fallback = rid
        return fallback

    def parse_neighbors(
        self, raw: str, process_id: str | None
    ) -> list[NeighborRecord] | None:
        if self._neighbor_parser is None:
            return None
        if not raw or not raw.strip():
            return []
        try:
            data = self._neighbor_parser(device=None).parse(output=raw)
        except self._empty_exc:
            return []
        except Exception as exc:
            raise ParserError(
                f"Genie failed to parse the neighbour table: {exc!r}"
            ) from exc

        records: list[NeighborRecord] = []
        for interface, block in (
            data.get("interfaces") or {}
        ).items():  # IOS / IOS-XE layout
            for rid, nbr in (block.get("neighbors") or {}).items():
                records.append(self._neighbor(rid, nbr, interface))
        vrfs = data.get("vrfs") or {}  # IOS-XR layout
        for vrf in [vrfs["default"]] if "default" in vrfs else list(vrfs.values()):
            for rid, nbr in (vrf.get("neighbors") or {}).items():
                records.append(self._neighbor(rid, nbr, nbr.get("interface")))
        records.extend(
            self._nxos_neighbors(data.get("vrf") or {}, process_id)
        )  # NX-OS layout
        return records

    def _nxos_neighbors(
        self, vrfs: dict, process_id: str | None
    ) -> list[NeighborRecord]:
        """NX-OS ``show ip ospf neighbors detail``: vrf > address family > instance > area > interface > neighbour."""
        records = []
        for vrf in [vrfs["default"]] if "default" in vrfs else list(vrfs.values()):
            for family in (vrf.get("address_family") or {}).values():
                for instance, inst in (family.get("instance") or {}).items():
                    if process_id is not None and str(instance) != process_id:
                        continue
                    for area, area_data in (inst.get("areas") or {}).items():
                        for interface, block in (
                            area_data.get("interfaces") or {}
                        ).items():
                            for rid, nbr in (block.get("neighbors") or {}).items():
                                record = self._neighbor(rid, nbr, interface)
                                record.area = str(area)
                                records.append(record)
        return records

    @staticmethod
    def _neighbor(router_id: str, nbr: dict, interface: str | None) -> NeighborRecord:
        state, role = normalize_state(nbr.get("state", ""))
        address = str(nbr["address"]) if nbr.get("address") else None
        if (
            role is None and nbr.get("dr_ip_addr") is not None
        ):  # NX-OS detail names the DR/BDR instead
            role = role_from_dr(address, nbr.get("dr_ip_addr"), nbr.get("bdr_ip_addr"))
        priority = nbr.get("priority")
        return NeighborRecord(
            router_id=str(router_id),
            state=state,
            role=role,
            interface=str(interface) if interface else None,
            address=address,
            priority=int(priority)
            if priority is not None and str(priority).isdigit()
            else None,
            dead_time=parse_dead_time(nbr.get("dead_time") or nbr.get("dead_timer")),
        )

    # ---------------------------------------------------------------- walking
    def from_genie(
        self, router_data: dict, network_data: dict, process_id: str | None
    ) -> Lsdb:
        """Flatten already-parsed Genie dictionaries (also used directly by the tests)."""
        lsdb = Lsdb(process_ids=self._instances(router_data))
        for area, lsa in self._iter_lsas(router_data, LSA_TYPE_ROUTER, process_id):
            router_lsa = self._router_lsa(area, lsa)
            if router_lsa is not None:
                lsdb.router_lsas.append(router_lsa)
        for area, lsa in self._iter_lsas(network_data, LSA_TYPE_NETWORK, process_id):
            addr = valid_lsa_id(lsa.get("lsa_id"))
            if not addr:
                logger.debug(
                    "Skipping Genie network LSA without valid lsa_id in area %s", area
                )
                continue
            body = ((lsa.get("ospfv2") or {}).get("body") or {}).get("network") or {}
            attached = [
                r
                for r in (valid_lsa_id(x) for x in (body.get("attached_routers") or {}))
                if r
            ]
            lsdb.network_lsas.append(
                NetworkLsa(
                    address=addr,
                    dr=valid_lsa_id(lsa.get("adv_router")),
                    area=area,
                    mask=body.get("network_mask"),
                    attached=attached,
                    seq=self._seq(lsa),
                    age=self._age(lsa),
                )
            )
        return lsdb

    @staticmethod
    def _vrfs(parsed: dict) -> list[dict]:
        """Default VRF only; if Genie used another label, fall back to what is there."""
        vrfs = parsed.get("vrf") or {}
        if DEFAULT_VRF in vrfs:
            return [vrfs[DEFAULT_VRF]]
        if vrfs:
            logger.warning(
                "No '%s' VRF in Genie output; using: %s", DEFAULT_VRF, ", ".join(vrfs)
            )
        return list(vrfs.values())

    def _iter_lsas(self, parsed: dict, lsa_type: int, process_id: str | None):
        """Yield ``(area, lsa)`` for every LSA of ``lsa_type`` in the selected process."""
        for vrf in self._vrfs(parsed):
            for family in (vrf.get("address_family") or {}).values():
                for instance_id, instance in (family.get("instance") or {}).items():
                    if process_id is not None and str(instance_id) != process_id:
                        continue
                    for area, area_data in (instance.get("areas") or {}).items():
                        types = (area_data.get("database") or {}).get("lsa_types") or {}
                        block = types.get(lsa_type) or types.get(str(lsa_type)) or {}
                        for lsa in (block.get("lsas") or {}).values():
                            yield dotted_area(str(area)), lsa

    def _instances(self, parsed: dict) -> list[str]:
        found: set[str] = set()
        for vrf in self._vrfs(parsed):
            for family in (vrf.get("address_family") or {}).values():
                found.update(str(i) for i in (family.get("instance") or {}))
        return sorted(found)

    @staticmethod
    def _metric(link: dict) -> int | None:
        """Base-topology (MT 0) metric of a router link."""
        topologies = link.get("topologies") or {}
        topology = topologies.get(0) or topologies.get("0")
        if topology is None and topologies:
            topology = next(iter(topologies.values()))
        try:
            return int((topology or {}).get("metric"))
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _header(lsa: dict[str, Any]) -> dict[str, Any]:
        return (lsa.get("ospfv2") or {}).get("header") or {}

    @classmethod
    def _age(cls, lsa: dict[str, Any]) -> int | None:
        try:
            return int(cls._header(lsa).get("age"))
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _seq(lsa: dict[str, Any]) -> int | None:
        return parse_seq(((lsa.get("ospfv2") or {}).get("header") or {}).get("seq_num"))

    def _router_lsa(self, area: str, lsa: dict[str, Any]) -> RouterLsa | None:
        header = self._header(lsa)
        rid = valid_lsa_id(lsa.get("adv_router") or lsa.get("lsa_id"))
        if not rid:
            logger.debug(
                "Skipping Genie router LSA without valid adv_router/lsa_id in area %s",
                area,
            )
            return None
        router = RouterLsa(
            router_id=rid,
            area=area,
            seq=self._seq(lsa),
            age=self._age(lsa),
            abr=bool(header.get("area_border_router")),
            asbr=bool(header.get("as_boundary_router")),
        )
        links = (((lsa.get("ospfv2") or {}).get("body") or {}).get("router") or {}).get(
            "links"
        ) or {}
        for link in links.values():
            kind = link_kind(str(link.get("type", "")))
            if kind is None:
                logger.debug(
                    "Router %s: ignoring unsupported link type %r",
                    router.router_id,
                    link.get("type"),
                )
                continue
            link_id = valid_lsa_id(link.get("link_id"))
            if not link_id:
                logger.debug(
                    "Router %s: skipping link with invalid link_id %r",
                    router.router_id,
                    link.get("link_id"),
                )
                continue
            metric = self._metric(link)  # for a stub: the cost of the advertised prefix
            link_data = (
                str(link.get("link_data")) if link.get("link_data") else None
            )  # stub: its mask
            router.links.append(
                LinkRecord(
                    kind=kind,
                    link_id=link_id,
                    metric=metric,
                    link_data=link_data,
                )
            )
        return router
