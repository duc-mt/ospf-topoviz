"""
==============================================================================
Module Name:   cisco_style.py
Description:   Source module cisco_style.py.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-10
Version:       1.0.0
License:       MIT
==============================================================================
Usage:         python3 cisco_style.py [options]
Notes:         Requires Python 3.8+
==============================================================================
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field

from src.vendors.base import (
    dotted_area,
    valid_lsa_id,
    UNKNOWN_AREA,
    KIND_STUB,
    ExternalLsa,
    LinkRecord,
    Lsdb,
    LsdbAdapter,
    NeighborRecord,
    NetworkLsa,
    ParserError,
    RouterLsa,
    TeLinkLsa,
    dotted_mask,
    link_kind,
    normalize_state,
    parse_dead_time,
    parse_seq,
    parse_te_bandwidth_bps,
)

logger = logging.getLogger(__name__)

_IP = r"\d+\.\d+\.\d+\.\d+"
_HEADER = re.compile(rf"OSPF Router with ID\s*\(({_IP})\)(.*)")
_PROCESS = re.compile(r"\((?:Process|Instance) ID\s+([^)\s]+)\)")
_VRF = re.compile(r"\(VRF\s+([^)\s]+)\)")
_AREA = re.compile(
    r"(?:Router|Net(?:work)?)\s+Link\s+States\s*\(Area\s+([\d.]+)[^)]*\)",
    re.IGNORECASE,
)
#: Header above the external LSAs: ``AS External Link States`` (FRR), ``Type-5 AS External Link States`` and
#: ``Type-7 AS External Link States (Area 1)`` (IOS), ``NSSA-external Link States (Area 0.0.0.1 [NSSA])`` (FRR).
_EXT_HEADER = re.compile(
    r"((?:Type-[57]\s+)?(?:AS[\s-]+External|NSSA[\s-]*external))\s+Link\s+States"
    r"(?:\s*\(Area\s+([\d.]+)[^)]*\))?",
    re.IGNORECASE,
)
_NSSA_WORDS = re.compile(r"nssa|type-7", re.IGNORECASE)
_EXT_METRIC_TYPE = re.compile(r"^\s*Metric\s+Type\s*:\s*[EN]?([12])\b", re.IGNORECASE)
_EXT_METRIC = re.compile(r"^\s*Metric\s*:\s*(\d+)", re.IGNORECASE)
_EXT_FORWARD = re.compile(
    r"^\s*(?:NSSA:\s*)?Forward(?:ing)?\s+Address\s*:\s*(\S+)", re.IGNORECASE
)
_EXT_TAG = re.compile(
    r"^\s*External\s+Route\s+Tag\s*:\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE
)
_LS_START = re.compile(r"^\s*LS\s+age\s*:", re.IGNORECASE)
_LS_AGE = re.compile(r"^\s*LS\s+age\s*:\s*(?:MAXAGE\s*\(\s*)?(\d+)", re.IGNORECASE)
_ABR_LINE = re.compile(r"^\s*Area\s+Border\s+Router\s*$", re.IGNORECASE)
_ASBR_LINE = re.compile(r"^\s*AS\s+Boundary\s+Router\s*$", re.IGNORECASE)
_ROUTER_FLAGS = re.compile(r"^\s*Flags:\s*0x([0-9a-fA-F]+)", re.IGNORECASE)
_FRR_NEIGHBOR = re.compile(
    rf"^\s*({_IP})\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+({_IP})\s+(\S+)\s+\d+\s+\d+\s+\d+\s*$"
)
_LS_SEQ = re.compile(r"^\s*LS\s+Seq(?:uence)?\s+Number\s*:\s*(\S+)", re.IGNORECASE)
_LS_TYPE = re.compile(r"^\s*LS\s+Type\s*:\s*(.+?)\s*$", re.IGNORECASE)
_LS_ID = re.compile(rf"^\s*Link\s+State\s+ID\s*:\s*({_IP})", re.IGNORECASE)
_ADV = re.compile(rf"^\s*Advertising\s+Router\s*:\s*({_IP})", re.IGNORECASE)
_LINK = re.compile(
    r"^\s*Link\s+connected\s+to\s*:\s*(?:an?\s+)?(.+?)\s*$", re.IGNORECASE
)
_LINK_ID = re.compile(rf"^\s*\(Link\s+ID\)\s*[^:]*:\s*({_IP})", re.IGNORECASE)
_LINK_DATA = re.compile(rf"^\s*\(Link\s+Data\)\s*[^:]*:\s*({_IP})", re.IGNORECASE)
_METRIC = re.compile(r"^\s*TOS\s+0\s+Metrics?\s*:\s*(\d+)", re.IGNORECASE)
_MASK = re.compile(r"^\s*Network\s+Mask\s*:\s*(\S+)", re.IGNORECASE)
_ATTACHED = re.compile(rf"^\s*Attached\s+Router\s*:\s*({_IP})", re.IGNORECASE)
_OPAQUE_AREA_HDR = re.compile(
    r"(?:Opaque|Area\s+Opaque|Type-10\s+Opaque)[^\n(]*\(Area\s+([\d.]+)[^)]*\)",
    re.IGNORECASE,
)
_OPAQUE_TYPE = re.compile(
    r"^\s*Opaque\s+Type\s*:\s*(?:.*?\((\d+)\)|(\d+))", re.IGNORECASE
)
_SUBTLV_HDR = re.compile(r"^\s*Sub-TLV\s+Type\s*:", re.IGNORECASE)
_TE_LINK_ID = re.compile(rf"^\s*Link\s+ID\s*:\s*({_IP})", re.IGNORECASE)
_TE_LOCAL_IP = re.compile(
    rf"^\s*(?:Local\s+Interface\s+IP\s+Address|Interface\s+Address)\s*:\s*({_IP})",
    re.IGNORECASE,
)
_TE_REMOTE_IP = re.compile(
    rf"^\s*(?:Remote\s+Interface\s+IP\s+Address|Neighbor\s+Address)\s*:\s*({_IP})",
    re.IGNORECASE,
)
_TE_METRIC = re.compile(
    r"^\s*(?:Traffic\s+Engineering\s+Metric|TE\s+Metric)\s*:\s*(\d+)",
    re.IGNORECASE,
)
_TE_MAX_BW = re.compile(
    r"^\s*(?:Maximum\s+Bandwidth|Max\.?\s+Bandwidth|Physical\s+Bandwidth)\s*:\s*(.+)",
    re.IGNORECASE,
)
_TE_MAX_RES_BW = re.compile(
    r"^\s*(?:Maximum\s+Reservable\s+Bandwidth|Max\.?\s+Reservable\s+Bandwidth|Res\.\s+Global\s+BW)\s*:\s*(.+)",
    re.IGNORECASE,
)
_TE_UNRES_PRIO = re.compile(
    r"^\s*(?:Res\.\s+BW\s+)?Priority\s*([0-7])\s*:\s*(.+)", re.IGNORECASE
)
_TE_ADMIN_GROUP = re.compile(
    r"^\s*(?:Resource\s+Class/Color|Admin\.?\s*Group|Administrative\s+Group)\s*:\s*(0x[0-9a-fA-F]+|\d+)",
    re.IGNORECASE,
)
_TE_SRLG = re.compile(
    r"^\s*(?:Shared\s+Risk\s+Link\s+Group|SRLG)\s*:\s*(.+)", re.IGNORECASE
)

DEFAULT_VRF = "default"


@dataclass
class _Lsa:
    area: str
    process: str | None
    vrf: str | None
    lsa_type: str = ""
    lsa_id: str = ""
    adv: str = ""
    seq: int | None = None
    age: int | None = None
    abr: bool = False
    asbr: bool = False
    mask: str | None = None
    attached: list[str] = field(default_factory=list)
    links: list[LinkRecord] = field(default_factory=list)
    #: External LSAs only: which header the LSA sits under (``True`` = an NSSA / Type 7 header).
    nssa: bool = False
    metric_type: str | None = None  # "1" | "2" as printed
    metric: int | None = None
    forward: str | None = None
    tag: int | None = None


class CiscoStyleTextAdapter(LsdbAdapter):
    """Parse Cisco-style ``show ip ospf database router|network`` text."""

    filters_by_process = True

    def __init__(
        self,
        platform: str,
        metric_hint: str = "",
        neighbor_format: str | None = None,
        route_format: str | None = None,
    ) -> None:
        """
        Args:
            platform: Name used in error messages (e.g. ``"Arista EOS"``).
            metric_hint: Extra advice appended when the output has no link metrics.
            neighbor_format: ``"frr"`` or ``"arista"`` - which neighbour-table layout to parse (``None`` = none).
            route_format: ``"frr"`` or ``"eos"`` - which routing-table layout to parse (``None`` = none).
        """
        self.platform = platform
        self.metric_hint = metric_hint
        self.neighbor_format = neighbor_format
        self.route_format = route_format

    # ------------------------------------------------------------------ parse
    def parse(self, raw_router: str, raw_network: str, process_id: str | None) -> Lsdb:
        lsdb = Lsdb()
        router_text, seen = self._scan(raw_router)
        network_text, seen_net = self._scan(raw_network)
        lsdb.process_ids = sorted(set(seen.processes) | set(seen_net.processes))
        lsdb.router_id = next(
            (
                rid
                for rid, proc, vrf in seen.headers
                if (vrf in (None, DEFAULT_VRF))
                and (process_id is None or proc in (None, process_id))
            ),
            None,
        )

        for lsa in router_text:
            if self._wanted(lsa, process_id) and lsa.lsa_type.lower().startswith(
                "router"
            ):
                rid = valid_lsa_id(lsa.adv or lsa.lsa_id)
                if not rid:
                    logger.debug(
                        "Skipping truncated router LSA without router/adv ID in area %s",
                        lsa.area,
                    )
                    continue
                links = [lk for lk in lsa.links if valid_lsa_id(lk.link_id)]
                lsdb.router_lsas.append(
                    RouterLsa(
                        router_id=rid,
                        area=dotted_area(lsa.area),
                        links=links,
                        seq=lsa.seq,
                        age=lsa.age,
                        abr=lsa.abr,
                        asbr=lsa.asbr,
                    )
                )
        for lsa in network_text:
            if self._wanted(lsa, process_id) and lsa.lsa_type.lower().startswith(
                "network"
            ):
                addr = valid_lsa_id(lsa.lsa_id)
                if not addr:
                    logger.debug(
                        "Skipping truncated network LSA without LS ID in area %s",
                        lsa.area,
                    )
                    continue
                attached = [r for r in (valid_lsa_id(x) for x in lsa.attached) if r]
                lsdb.network_lsas.append(
                    NetworkLsa(
                        address=addr,
                        dr=valid_lsa_id(lsa.adv),
                        area=dotted_area(lsa.area),
                        mask=dotted_mask(lsa.mask),
                        attached=attached,
                        seq=lsa.seq,
                        age=lsa.age,
                    )
                )
        self._require_metrics(lsdb)
        return lsdb

    @staticmethod
    def _wanted(lsa: _Lsa, process_id: str | None) -> bool:
        if lsa.vrf is not None and lsa.vrf != DEFAULT_VRF:
            return False
        return process_id is None or lsa.process is None or lsa.process == process_id

    def _require_metrics(self, lsdb: Lsdb) -> None:
        """Fail loudly if links exist but none carries a metric (summary view instead of detail)."""
        links = [
            link for r in lsdb.router_lsas for link in r.links if link.kind != KIND_STUB
        ]
        if links and all(link.metric is None for link in links):
            raise ParserError(
                f"{self.platform}: router LSAs were found but none has a 'TOS 0 Metric' line, so link "
                f"costs are unknown. {self.metric_hint}".strip()
            )

    # --------------------------------------------------------------- external
    def parse_external(
        self, raw_external: str, raw_nssa: str, process_id: str | None
    ) -> tuple[list[ExternalLsa], list[ExternalLsa]]:
        """Parse ``show ip ospf database external`` and ``... nssa-external`` into ``(type5, type7)``.

        Either text may hold both kinds (the header above each LSA says which it is), so a platform that
        prints them together is read correctly too. An LSA missing its advertising router, prefix or metric
        is skipped with a debug message instead of failing the poll: these LSAs are extra detail.
        """
        type5: list[ExternalLsa] = []
        type7: list[ExternalLsa] = []
        for raw, is_nssa in ((raw_external, False), (raw_nssa, True)):
            lsas, _seen = self._scan(raw, default_nssa=is_nssa)
            for lsa in lsas:
                if not self._wanted(lsa, process_id):
                    continue
                external = self._external_from(lsa)
                if external is not None:
                    (type7 if external.is_nssa else type5).append(external)
        return type5, type7

    def parse_opaque_te(
        self, raw_opaque: str, process_id: str | None
    ) -> list[TeLinkLsa]:
        """Parse Type 10 Opaque Area TE Link LSAs (RFC 3630 / RFC 4203 SRLGs)."""
        return parse_cisco_style_opaque_te(raw_opaque, process_id)

    @staticmethod
    def _external_from(lsa: _Lsa) -> ExternalLsa | None:
        """Turn a scanned external LSA into the neutral model (``None`` if it is not one, or is incomplete)."""
        kind = lsa.lsa_type.lower()
        if "external" not in kind:
            return None
        nssa = lsa.nssa or bool(_NSSA_WORDS.search(kind))
        mask = dotted_mask(lsa.mask)
        if not (lsa.adv and lsa.lsa_id and mask and lsa.metric is not None):
            logger.debug(
                "Skipping incomplete external LSA %s from %s", lsa.lsa_id, lsa.adv
            )
            return None
        try:
            prefix = str(ipaddress.ip_network(f"{lsa.lsa_id}/{mask}", strict=False))
        except ValueError:
            logger.debug(
                "Skipping external LSA with a bad prefix: %s/%s", lsa.lsa_id, mask
            )
            return None
        letter = "N" if nssa else "E"
        return ExternalLsa(
            adv_router=lsa.adv,
            prefix=prefix,
            metric=lsa.metric,
            metric_type=f"{letter}{lsa.metric_type or '2'}",
            forwarding_address=lsa.forward or "0.0.0.0",
            tag=lsa.tag or 0,
            area=dotted_area(lsa.area) if nssa and lsa.area != UNKNOWN_AREA else None,
            age=lsa.age,
            seq=lsa.seq,
        )

    # ------------------------------------------------------------- neighbours
    def parse_neighbors(
        self, raw: str, process_id: str | None
    ) -> list[NeighborRecord] | None:
        if self.neighbor_format == "frr":
            return self._frr_neighbors(raw)
        if self.neighbor_format == "arista":
            return self._arista_neighbors(raw, process_id)
        return None

    @staticmethod
    def _frr_neighbors(raw: str) -> list[NeighborRecord]:
        """FRR/VyOS ``show ip ospf neighbor``: the Interface column is ``ifname:local-address``."""
        records = []
        for line in (raw or "").splitlines():
            m = _FRR_NEIGHBOR.match(line)
            if not m:
                continue
            rid, pri, state_text, _uptime, dead, address, interface = m.groups()
            name, _, local = interface.rpartition(":")
            if not name or not re.fullmatch(_IP, local):  # no ":address" suffix
                name = interface
            state, role = normalize_state(state_text)
            records.append(
                NeighborRecord(
                    router_id=rid,
                    state=state,
                    role=role,
                    interface=name,
                    address=address,
                    priority=int(pri),
                    dead_time=parse_dead_time(dead),
                )
            )
        return records

    @staticmethod
    def _arista_neighbors(raw: str, process_id: str | None) -> list[NeighborRecord]:
        """Arista ``show ip ospf neighbor``: ``ID Instance VRF Pri State Dead-Time Address Interface``
        (the Instance column is absent in some filtered views)."""
        records = []
        for line in (raw or "").splitlines():
            tokens = line.split()
            if len(tokens) not in (7, 8) or not re.fullmatch(_IP, tokens[0]):
                continue
            instance, vrf = (
                (tokens[1], tokens[2]) if len(tokens) == 8 else (None, tokens[1])
            )
            if vrf != DEFAULT_VRF or (
                process_id is not None and instance not in (None, process_id)
            ):
                continue
            state, role = normalize_state(tokens[-4])
            records.append(
                NeighborRecord(
                    router_id=tokens[0],
                    state=state,
                    role=role,
                    interface=tokens[-1],
                    address=tokens[-2],
                    priority=int(tokens[-5]) if tokens[-5].isdigit() else None,
                    dead_time=parse_dead_time(tokens[-3]),
                )
            )
        return records

    # ---------------------------------------------------------- state machine
    @staticmethod
    def _scan(raw: str, default_nssa: bool = False) -> tuple[list[_Lsa], _Seen]:
        """Walk the text once and return every LSA found, plus the process IDs seen."""
        seen = _Seen()
        lsas: list[_Lsa] = []
        process: str | None = None
        vrf: str | None = None
        area = UNKNOWN_AREA
        nssa_scope = default_nssa  # inside an NSSA / Type 7 section
        cur: _Lsa | None = None
        link: LinkRecord | None = None

        def close() -> None:
            nonlocal cur, link
            if cur is not None and cur.lsa_type:
                lsas.append(cur)
            cur, link = None, None

        for line in (raw or "").splitlines():
            header = _HEADER.search(line)
            if header:
                close()
                rest = header.group(2)
                p, v = _PROCESS.search(rest), _VRF.search(rest)
                process, vrf, area, nssa_scope = (
                    (p.group(1) if p else None),
                    (v.group(1) if v else None),
                    UNKNOWN_AREA,
                    default_nssa,
                )
                seen.headers.append((header.group(1), process, vrf))
                if process:
                    seen.processes.add(process)
                continue
            if (m := _AREA.search(line)) is not None:
                close()
                area, nssa_scope = m.group(1), False
                continue
            if (m := _EXT_HEADER.search(line)) is not None:
                close()  # Type 5 is domain-wide (no area); Type 7 names its NSSA
                area = m.group(2) or UNKNOWN_AREA
                nssa_scope = bool(_NSSA_WORDS.search(m.group(1)))
                continue
            if _LS_START.match(line):
                close()
                age = _LS_AGE.match(line)
                cur = _Lsa(
                    area=area,
                    process=process,
                    vrf=vrf,
                    age=int(age.group(1)) if age else None,
                    nssa=nssa_scope,
                )
                continue
            if cur is None:
                continue
            if m := _LS_TYPE.match(line):
                cur.lsa_type = m.group(1)
            elif m := _LS_ID.match(line):
                cur.lsa_id = m.group(1)
            elif m := _LS_SEQ.match(line):
                cur.seq = parse_seq(m.group(1))
            elif _ABR_LINE.match(line):
                cur.abr = True
            elif _ASBR_LINE.match(line):
                cur.asbr = True
            elif m := _ROUTER_FLAGS.match(line):
                bits = int(
                    m.group(1), 16
                )  # RFC 2328 A.4.2: B = 0x01 (ABR), E = 0x02 (ASBR)
                cur.abr, cur.asbr = (
                    cur.abr or bool(bits & 0x01),
                    cur.asbr or bool(bits & 0x02),
                )
            elif m := _ADV.match(line):
                cur.adv = m.group(1)
            elif m := _LINK.match(line):
                kind = link_kind(m.group(1))
                link = LinkRecord(kind=kind, link_id="", metric=None) if kind else None
                if link:
                    cur.links.append(link)
            elif link is not None and (m := _LINK_ID.match(line)):
                link.link_id = m.group(1)
            elif link is not None and (m := _LINK_DATA.match(line)):
                link.link_data = m.group(
                    1
                )  # own interface address; for stubs the network mask
            elif link is not None and (m := _METRIC.match(line)):
                link.metric = int(m.group(1))
            elif m := _EXT_METRIC_TYPE.match(line):
                if cur.metric_type is None:
                    cur.metric_type = m.group(1)
            elif m := _EXT_METRIC.match(line):
                if cur.metric is None:
                    cur.metric = int(m.group(1))
            elif m := _EXT_FORWARD.match(line):
                if cur.forward is None:
                    cur.forward = m.group(1)
            elif m := _EXT_TAG.match(line):
                if cur.tag is None:
                    cur.tag = int(m.group(1), 0)
            elif m := _MASK.match(line):
                cur.mask = m.group(1)
            elif m := _ATTACHED.match(line):
                cur.attached.append(m.group(1))
        close()
        return lsas, seen


@dataclass
class _Seen:
    processes: set[str] = field(default_factory=set)
    #: ``(router ID, process, vrf)`` of every "OSPF Router with ID" banner, in order.
    headers: list[tuple[str, str | None, str | None]] = field(default_factory=list)


def parse_cisco_style_opaque_te(
    raw: str, process_id: str | None = None
) -> list[TeLinkLsa]:
    """Parse Cisco/FRR/Arista-style Type 10 Opaque Area TE Link LSAs into ``TeLinkLsa`` records."""
    results: list[TeLinkLsa] = []
    process: str | None = None
    vrf: str | None = None
    area = UNKNOWN_AREA
    cur: dict | None = None

    def flush() -> None:
        nonlocal cur
        if cur is None:
            return
        if (vrf is None or vrf == DEFAULT_VRF) and (
            process_id is None or process in (None, process_id)
        ):
            lsa_type = cur.get("lsa_type", "").lower()
            adv = cur.get("adv") or ""
            link_id = cur.get("link_id") or ""
            opaque_type = cur.get("opaque_type")
            lsa_id = cur.get("lsa_id") or ""
            is_te_opaque = (opaque_type is None or opaque_type == 1) and (
                not lsa_id or lsa_id.split(".", 1)[0] == "1"
            )
            if "opaque" in lsa_type and is_te_opaque and adv and link_id:
                prios = cur.get("unreserved") or {}
                unres = [prios.get(i, 0.0) for i in range(8)] if prios else []
                results.append(
                    TeLinkLsa(
                        adv_router=adv,
                        area=dotted_area(cur["area"]),
                        link_id=link_id,
                        local_ip=cur.get("local_ip"),
                        remote_ip=cur.get("remote_ip"),
                        te_metric=cur.get("te_metric"),
                        max_bw_bps=cur.get("max_bw_bps"),
                        max_reservable_bw_bps=cur.get("max_res_bw_bps"),
                        unreserved_bw_bps=unres,
                        admin_groups=cur.get("admin_groups"),
                        srlgs=sorted(cur.get("srlgs") or ()),
                        age=cur.get("age"),
                        seq=cur.get("seq"),
                    )
                )
        cur = None

    for line in (raw or "").splitlines():
        if header := _HEADER.search(line):
            flush()
            rest = header.group(2)
            p, v = _PROCESS.search(rest), _VRF.search(rest)
            process = p.group(1) if p else None
            vrf = v.group(1) if v else None
            area = UNKNOWN_AREA
            continue
        if m := _OPAQUE_AREA_HDR.search(line):
            flush()
            area = m.group(1)
            continue
        if _LS_START.match(line):
            flush()
            age = _LS_AGE.match(line)
            cur = {
                "area": area,
                "age": int(age.group(1)) if age else None,
                "srlgs": set(),
                "unreserved": {},
            }
            continue
        if cur is None or _SUBTLV_HDR.match(line):
            continue
        if m := _LS_TYPE.match(line):
            cur["lsa_type"] = m.group(1)
        elif m := _LS_ID.match(line):
            cur["lsa_id"] = m.group(1)
        elif m := _OPAQUE_TYPE.match(line):
            cur["opaque_type"] = int(m.group(1) or m.group(2))
        elif m := _ADV.match(line):
            cur["adv"] = m.group(1)
        elif m := _LS_SEQ.match(line):
            cur["seq"] = parse_seq(m.group(1))
        elif m := _TE_LINK_ID.match(line):
            cur["link_id"] = m.group(1)
        elif m := _TE_LOCAL_IP.match(line):
            cur["local_ip"] = m.group(1)
        elif m := _TE_REMOTE_IP.match(line):
            cur["remote_ip"] = m.group(1)
        elif m := _TE_METRIC.match(line):
            cur["te_metric"] = int(m.group(1))
        elif m := _TE_MAX_BW.match(line):
            bw = parse_te_bandwidth_bps(m.group(1))
            if bw is not None:
                cur["max_bw_bps"] = bw
        elif m := _TE_MAX_RES_BW.match(line):
            bw = parse_te_bandwidth_bps(m.group(1))
            if bw is not None:
                cur["max_res_bw_bps"] = bw
        elif m := _TE_UNRES_PRIO.match(line):
            bw = parse_te_bandwidth_bps(m.group(2))
            if bw is not None:
                cur["unreserved"][int(m.group(1))] = bw
        elif m := _TE_ADMIN_GROUP.match(line):
            val = m.group(1)
            cur["admin_groups"] = (
                int(val, 16) if val.lower().startswith("0x") else int(val)
            )
        elif m := _TE_SRLG.match(line):
            for tok in re.findall(r"\b(?:0[xX][0-9a-fA-F]+|\d+)\b", m.group(1)):
                cur["srlgs"].add(int(tok, 0))
    flush()
    return results
