"""Poll local FRR OSPF JSON LSDB and push snapshots to OSPF TopoViz POST /api/ingest/lsdb."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any

from src.parser import DEFAULT_MAXAGE_IGNORE_AGE
from src.vendors.base import (
    KIND_P2P,
    KIND_STUB,
    KIND_TRANSIT,
    KIND_VIRTUAL,
    dotted_area,
    dotted_mask,
    parse_seq,
)

logger = logging.getLogger("ospf_tracker.passive.exporter")


def _link_kind_from_frr(raw_type: str) -> str:
    low = raw_type.lower()
    if "stub" in low:
        return KIND_STUB
    if "transit" in low:
        return KIND_TRANSIT
    if "virtual" in low:
        return KIND_VIRTUAL
    return KIND_P2P


def _normalize_metric_type(raw: Any, default: str = "E2") -> str:
    if raw is None:
        return default
    text = str(raw).strip().upper()
    if text in ("1", "E1") or text.startswith("E1"):
        return "E1"
    if text in ("2", "E2") or text.startswith("E2"):
        return "E2"
    if text.startswith("N1"):
        return "N1"
    if text.startswith("N2"):
        return "N2"
    return default


def _normalize_external_prefix(lsa: dict[str, Any]) -> str:
    raw_prefix = str(lsa.get("network") or lsa.get("linkStateId") or "").strip()
    if not raw_prefix:
        return ""
    if "/" not in raw_prefix:
        raw_mask = lsa.get("networkMask") or lsa.get("mask")
        if raw_mask is not None:
            mask = dotted_mask(str(raw_mask))
            raw_prefix = f"{raw_prefix}/{mask}" if mask else raw_prefix
        elif lsa.get("maskLength") is not None:
            raw_prefix = f"{raw_prefix}/{lsa['maskLength']}"
    try:
        return str(ipaddress.IPv4Network(raw_prefix, strict=False))
    except ValueError:
        return raw_prefix


def _poll_interval(raw: str | None) -> float:
    if raw is None or not str(raw).strip():
        return 2.0
    try:
        val = float(raw)
    except ValueError:
        return 2.0
    return max(0.5, val)


def _canonical_digest(payload: dict[str, Any]) -> str:
    """Hash LSDB content excluding volatile per-second ``age`` ticks (keeping MaxAge flush transitions)."""
    lsdb = payload.get("lsdb") or {}
    canonical: dict[str, Any] = {
        k: v
        for k, v in lsdb.items()
        if k
        not in (
            "router_lsas",
            "network_lsas",
            "external_lsas",
            "nssa_lsas",
            "te_lsas",
        )
    }
    for key in (
        "router_lsas",
        "network_lsas",
        "external_lsas",
        "nssa_lsas",
        "te_lsas",
    ):
        if key not in lsdb:
            continue
        items = []
        for entry in lsdb.get(key) or ():
            age = entry.get("age")
            cleaned = {k: v for k, v in entry.items() if k != "age"}
            cleaned["flushing"] = (
                isinstance(age, (int, float)) and age >= DEFAULT_MAXAGE_IGNORE_AGE
            )
            items.append(cleaned)
        canonical[key] = items
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def frr_json_to_ingest_payload(
    router_json: dict[str, Any],
    network_json: dict[str, Any] | None = None,
    external_json: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert FRR ``show ip ospf database ... json`` dicts to ``POST /api/ingest/lsdb`` payload."""
    router_lsas: list[dict[str, Any]] = []
    for area_key, area_body in (router_json.get("areas") or {}).items():
        area = dotted_area(str(area_key))
        for lsa in area_body.get("routerLinkStates") or ():
            links = []
            for lk in lsa.get("links") or ():
                kind = _link_kind_from_frr(str(lk.get("linkType") or "p2p"))
                if kind == KIND_STUB:
                    link_id = str(lk.get("network") or lk.get("linkId") or "")
                    link_data = lk.get("mask") or lk.get("linkData")
                else:
                    link_id = str(
                        lk.get("neighborRouterId")
                        or lk.get("designatedRouterAddress")
                        or lk.get("linkId")
                        or ""
                    )
                    link_data = lk.get("routerInterfaceAddress") or lk.get("linkData")
                if not link_id:
                    continue
                links.append(
                    {
                        "kind": kind,
                        "link_id": link_id,
                        "metric": lk.get("metric"),
                        "link_data": link_data,
                    }
                )
            flags = lsa.get("routerLsaFlags") or {}
            router_lsas.append(
                {
                    "router_id": str(
                        lsa.get("advertisingRouter") or lsa.get("linkStateId") or ""
                    ),
                    "area": area,
                    "age": lsa.get("lsaAge"),
                    "seq": parse_seq(lsa.get("lsaSeqNumber")),
                    "abr": bool(flags.get("abr", False)),
                    "asbr": bool(flags.get("asbr", False)),
                    "links": links,
                }
            )

    network_lsas: list[dict[str, Any]] = []
    for area_key, area_body in ((network_json or {}).get("areas") or {}).items():
        area = dotted_area(str(area_key))
        for lsa in area_body.get("networkLinkStates") or ():
            network_lsas.append(
                {
                    "address": str(lsa.get("linkStateId") or ""),
                    "dr": str(lsa.get("advertisingRouter") or ""),
                    "area": area,
                    "mask": lsa.get("networkMask"),
                    "attached": [str(a) for a in (lsa.get("attachedRouters") or ())],
                    "age": lsa.get("lsaAge"),
                    "seq": parse_seq(lsa.get("lsaSeqNumber")),
                }
            )

    external_lsas: list[dict[str, Any]] = []
    for lsa in (external_json or {}).get("asExternalLinkStates") or ():
        prefix = _normalize_external_prefix(lsa)
        if not prefix:
            continue
        external_lsas.append(
            {
                "adv_router": str(lsa.get("advertisingRouter") or ""),
                "prefix": prefix,
                "metric": int(lsa.get("metric") or 0),
                "metric_type": _normalize_metric_type(lsa.get("metricType"), "E2"),
                "forwarding_address": str(lsa.get("forwardAddress") or "0.0.0.0"),
                "tag": int(lsa.get("tag") or 0),
                "age": lsa.get("lsaAge"),
                "seq": parse_seq(lsa.get("lsaSeqNumber")),
            }
        )

    return {
        "source": "passive_frr",
        "mode": "snapshot",
        "lsdb": {
            "router_id": router_json.get("routerId"),
            "router_lsas": router_lsas,
            "network_lsas": network_lsas,
            "external_lsas": external_lsas,
        },
    }


class PassiveExporter:
    """Pushes changed FRR JSON LSDB snapshots to ``POST /api/ingest/lsdb``."""

    def __init__(
        self,
        ingest_url: str,
        token: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.ingest_url = ingest_url
        self.token = (
            token
            if token is not None
            else os.environ.get("OSPF_MONITOR_INGEST_TOKEN", "")
        )
        self.timeout = timeout
        self._last_digest: str | None = None

    def push_if_changed(
        self,
        router_json: dict[str, Any],
        network_json: dict[str, Any] | None = None,
        external_json: dict[str, Any] | None = None,
    ) -> bool:
        """Convert FRR JSON dicts and POST only if the canonical LSDB digest changed."""
        payload = frr_json_to_ingest_payload(router_json, network_json, external_json)
        if not payload["lsdb"]["router_lsas"]:
            return False
        digest = _canonical_digest(payload)
        if digest == self._last_digest:
            return False

        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        headers = {"Content-Type": "application/json; charset=utf-8"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(
            self.ingest_url, data=body, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                if 200 <= getattr(resp, "status", 200) < 300:
                    self._last_digest = digest
                    return True
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            logger.warning("Passive FRR ingest push failed: %s", exc)
        return False


def _vtysh_json(cmd: str) -> dict[str, Any]:
    out = subprocess.check_output(["vtysh", "-c", cmd], text=True, timeout=15)
    return json.loads(out or "{}")


def main() -> None:  # pragma: no cover - runtime daemon entry point
    logging.basicConfig(level=logging.INFO)
    url = os.environ.get(
        "OSPF_TOPOVIZ_INGEST_URL", "http://127.0.0.1:8080/api/ingest/lsdb"
    )
    interval = _poll_interval(os.environ.get("OSPF_PASSIVE_POLL_SECONDS", "2.0"))
    poll_external = os.environ.get(
        "OSPF_PASSIVE_POLL_EXTERNAL", ""
    ).strip().lower() in (
        "1",
        "true",
        "yes",
    )
    exp = PassiveExporter(ingest_url=url)
    while True:
        try:
            r = _vtysh_json("show ip ospf database router json")
            n = _vtysh_json("show ip ospf database network json")
            ext = None
            if poll_external:
                try:
                    ext = _vtysh_json("show ip ospf database external json")
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    logger.warning("FRR external LSDB poll failed: %s", exc)
            exp.push_if_changed(r, n, ext)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            logger.warning("FRR passive poll failed: %s", exc)
        time.sleep(interval)


if __name__ == "__main__":
    main()
