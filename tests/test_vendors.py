"""
==============================================================================
Module Name:   test_vendors.py
Description:   Source module test_vendors.py.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-10
Version:       1.0.0
License:       MIT
==============================================================================
Usage:         python3 test_vendors.py [options]
Notes:         Requires Python 3.8+
==============================================================================
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from src.config import ConfigError, parse_process_id
from src.parser import OSPFParser
from src.vendors import UnsupportedVendorError, get_profile, supported_device_types
from src.vendors.base import ParserError, dotted_mask, link_kind

SAMPLES = Path(__file__).resolve().parents[1] / "samples"

HAS_GENIE = importlib.util.find_spec("genie") is not None

EXPECTED_NODES = {"10.0.0.1", "10.0.0.2", "10.0.0.3", "net-192.168.1.1"}
EXPECTED_EDGES = {
    ("10.0.0.1", "10.0.0.2", 10, "point-to-point"),
    ("10.0.0.2", "10.0.0.1", 20, "point-to-point"),  # asymmetric cost
    ("10.0.0.1", "net-192.168.1.1", 1, "transit"),
    ("10.0.0.3", "net-192.168.1.1", 5, "transit"),
    ("net-192.168.1.1", "10.0.0.1", 0, "attachment"),
    ("net-192.168.1.1", "10.0.0.3", 0, "attachment"),
}
VENDORS = ["cisco_ios", "juniper_junos", "arista_eos", "vyos", "huawei", "aruba_aoscx"]


def load(vendor: str) -> tuple[str, str]:
    d = SAMPLES / vendor
    return (d / "router_lsdb.txt").read_text(), (d / "network_lsdb.txt").read_text()


@pytest.mark.parametrize("vendor", VENDORS)
def test_vendor_sample_yields_canonical_topology(vendor):
    if vendor in ("cisco_ios", "juniper_junos") and not HAS_GENIE:
        pytest.skip(f"pyATS/Genie is not installed; skipping {vendor}")
    parsed = OSPFParser(vendor).parse(*load(vendor))
    assert {n["id"] for n in parsed["nodes"]} == EXPECTED_NODES
    assert {
        (e["source"], e["target"], e["metric"], e["link_type"]) for e in parsed["edges"]
    } == EXPECTED_EDGES
    net = next(n for n in parsed["nodes"] if n["type"] == "network")
    assert (net["prefix"], net["dr"], net["mask"]) == (
        "192.168.1.0/24",
        "10.0.0.1",
        "255.255.255.0",
    )
    assert all(
        n["resolved"] for n in parsed["nodes"]
    )  # stubs are ignored, nothing dangling


@pytest.mark.parametrize("vendor", ["cisco_ios", "huawei"])
def test_process_filter_matches_and_rejects(vendor):
    if vendor == "cisco_ios" and not HAS_GENIE:
        pytest.skip("pyATS/Genie is not installed; skipping cisco_ios")
    router, network = load(vendor)
    assert OSPFParser(vendor, process_id=1).parse(router, network)["nodes"]
    with pytest.raises(ParserError, match="process 99"):
        OSPFParser(vendor, process_id=99).parse(router, network)


def test_arista_instance_id_is_the_process_id():
    router, network = load("arista_eos")
    assert OSPFParser("arista_eos", process_id=1).parse(router, network)["nodes"]
    with pytest.raises(ParserError):
        OSPFParser("arista_eos", process_id=2).parse(router, network)


def test_arista_non_default_vrf_is_skipped():
    router, network = load("arista_eos")
    other_vrf = router.replace("(VRF default)", "(VRF red)")
    with pytest.raises(ParserError, match="No router"):
        OSPFParser("arista_eos").parse(other_vrf, network)


def test_arista_summary_view_fails_loudly_with_hint():
    """If the router command returns links without metrics, say so instead of guessing costs."""
    router, network = load("arista_eos")
    stripped = "\n".join(line for line in router.splitlines() if "TOS 0" not in line)
    with pytest.raises(ParserError, match="detail"):
        OSPFParser("arista_eos").parse(stripped, network)


def test_junos_multi_area_is_split_per_area():
    if not HAS_GENIE:
        pytest.skip("pyATS/Genie is not installed; skipping juniper_junos")
    router, network = load("juniper_junos")
    # An ABR prints one block per area; give R3's LSA its own area 0.0.0.1 block.
    head = router.split("Router  *10.0.0.1")[0]
    r1, r2, r3 = ("Router  *" + part for part in router.split("Router  *")[1:])
    two_areas = head + r1 + r2 + head + r3
    parsed = OSPFParser("juniper_junos").parse(
        two_areas.replace(head + r3, head.replace("0.0.0.0", "0.0.0.1") + r3), network
    )
    areas = {n["id"]: n["areas"] for n in parsed["nodes"]}
    assert areas["10.0.0.1"] == ["0.0.0.0"]
    assert "0.0.0.1" in areas["10.0.0.3"]


def test_no_network_lsas_is_fine():
    router, _ = load("huawei")
    parsed = OSPFParser("huawei").parse(router, "")
    assert not any(e["link_type"] == "attachment" for e in parsed["edges"])
    # The transit network exists only as a dangling reference (no Type 2 LSA in the database).
    net = next(n for n in parsed["nodes"] if n["type"] == "network")
    assert net["resolved"] is False


# ------------------------------------------------- IOS-XR / NX-OS via Genie fixtures
def _genie_fixture(relative: str) -> dict:
    genie = pytest.importorskip("genie.libs.parser")
    path = Path(genie.__file__).parent / relative
    if not path.exists():
        pytest.skip(f"Genie fixture not shipped: {relative}")
    spec = importlib.util.spec_from_file_location("fixture", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.expected_output


def _count_default_vrf(data: dict, lsa_type: int) -> int:
    total = 0
    for inst in data["vrf"]["default"]["address_family"]["ipv4"]["instance"].values():
        for area in inst["areas"].values():
            total += len(area["database"]["lsa_types"][lsa_type]["lsas"])
    return total


@pytest.mark.parametrize(
    "device_type, router_fx, network_fx",
    [
        (
            "cisco_xr",
            "iosxr/tests/ShowOspfVrfAllInclusiveDatabaseRouter/cli/equal/golden_output_1_expected.py",
            "iosxr/tests/ShowOspfVrfAllInclusiveDatabaseNetwork/cli/equal/golden_output_1_expected.py",
        ),
        (
            "cisco_nxos",
            "nxos/tests/ShowIpOspfDatabaseRouterDetail/cli/equal/golden_output_1_expected.py",
            "nxos/tests/ShowIpOspfDatabaseNetworkDetail/cli/equal/golden_output_expected.py",
        ),
    ],
)
def test_xr_and_nxos_genie_schema_is_walked(device_type, router_fx, network_fx):
    router, network = _genie_fixture(router_fx), _genie_fixture(network_fx)
    adapter = OSPFParser(device_type).adapter
    lsdb = adapter.from_genie(router, network, None)
    # Default VRF only: VRF1's LSAs in the fixture must not leak in.
    assert len(lsdb.router_lsas) == _count_default_vrf(router, 1) > 0
    assert len(lsdb.network_lsas) == _count_default_vrf(network, 2) > 0
    # (The fixtures keep their point-to-point links in VRF1, which is correctly skipped.)
    kinds = {link.kind for r in lsdb.router_lsas for link in r.links}
    assert {"transit", "stub"} <= kinds
    assert all(
        isinstance(link.metric, int)
        for r in lsdb.router_lsas
        for link in r.links
        if link.kind != "stub"
    )
    assert all(n.attached for n in lsdb.network_lsas)


# ------------------------------------------------------------ registry / helpers
def test_registry_commands():
    ios = get_profile("cisco_ios")
    assert ios.command("router", None) == "show ip ospf database router"
    assert ios.command("router", "7") == "show ip ospf 7 database router"
    assert (
        get_profile("huawei").command("network", "1") == "display ospf 1 lsdb network"
    )
    assert (
        get_profile("juniper_junos").command("router", "1")
        == "show ospf database router extensive"
    )  # no pid form
    assert (
        ios.command("router", "1", "show ip ospf {pid} database router self-originate")
        == "show ip ospf 1 database router self-originate"
    )
    with pytest.raises(ConfigError):
        ios.command("router", None, "show ip ospf {pid} database router")


def test_unsupported_vendor_messages():
    with pytest.raises(UnsupportedVendorError, match="not supported yet"):
        get_profile("mikrotik_routeros")
    with pytest.raises(UnsupportedVendorError, match="Supported:"):
        get_profile("no_such_vendor")
    assert {
        "cisco_ios",
        "juniper_junos",
        "arista_eos",
        "vyos",
        "huawei",
        "aruba_aoscx",
    } <= set(supported_device_types())


@pytest.mark.parametrize(
    "value, expected", [(1, "1"), ("mpls1", "mpls1"), (None, None), ("", None)]
)
def test_process_id_accepts_numbers_and_names(value, expected):
    assert parse_process_id(value) == expected


@pytest.mark.parametrize("bad", ["1; reload", "1 | include x", "$(id)", "a" * 65])
def test_process_id_rejects_command_injection(bad):
    with pytest.raises(ConfigError):
        parse_process_id(bad)


def test_helpers():
    assert (
        dotted_mask("/24") == "255.255.255.0"
        and dotted_mask("255.255.0.0") == "255.255.0.0"
    )
    assert dotted_mask("garbage") is None and dotted_mask(None) is None
    assert link_kind("another Router (point-to-point)") == "p2p"  # IOS / IOS-XR wording
    assert link_kind("router (point-to-point)") == "p2p"  # NX-OS wording
    assert link_kind("P-2-P") == "p2p" and link_kind("TransNet") == "transit"
    assert (
        link_kind("a Stub Network") == "stub" and link_kind("Virtual Link") == "virtual"
    )
    assert link_kind("something else") is None


# --------------------------------------- every platform reports the interface address
EXPECTED_INTERFACES = {
    ("10.0.0.1", "10.0.0.2"): "10.12.0.1",
    ("10.0.0.2", "10.0.0.1"): "10.12.0.2",
    ("10.0.0.1", "net-192.168.1.1"): "192.168.1.1",
    ("10.0.0.3", "net-192.168.1.1"): "192.168.1.3",
}


@pytest.mark.parametrize("vendor", VENDORS)
def test_vendor_sample_reports_interface_addresses(vendor):
    """'Link Data' (the router's own interface address) survives every adapter, stubs excluded."""
    if vendor in ("cisco_ios", "juniper_junos") and not HAS_GENIE:
        pytest.skip(f"pyATS/Genie is not installed; skipping {vendor}")
    parsed = OSPFParser(vendor).parse(*load(vendor))
    got = {
        (e["source"], e["target"]): e.get("interface_address")
        for e in parsed["edges"]
        if e["link_type"] != "attachment"
    }
    assert got == EXPECTED_INTERFACES


def test_truncated_cisco_and_huawei_lsas_do_not_create_empty_ghost_nodes():
    from src.vendors.cisco_style import CiscoStyleTextAdapter
    from src.vendors.huawei import HuaweiAdapter

    # Reuse real repo samples with ID lines stripped to simulate truncated LSAs
    ios_r, ios_n = load("cisco_ios")
    ios_r_trunc = ios_r + (
        "\n  LS age: 100\n  LS Type: Router Links\n"
        "    Link connected to: another Router (point-to-point)\n"
        "       TOS 0 Metrics: 10\n"
    )
    ios_n_trunc = ios_n + (
        "\n  LS age: 100\n  LS Type: Network Links\n  Network Mask: /24\n"
    )
    ios_lsdb = CiscoStyleTextAdapter("Cisco IOS").parse(ios_r_trunc, ios_n_trunc, None)
    assert all(r.router_id for r in ios_lsdb.router_lsas)
    assert all(n.address for n in ios_lsdb.network_lsas)
    assert all(lk.link_id for r in ios_lsdb.router_lsas for lk in r.links)
    ios_ids = {n["id"] for n in OSPFParser.build_topology(ios_lsdb)["nodes"]}
    assert "" not in ios_ids and "net-" not in ios_ids

    hw_r, hw_n = load("huawei")
    hw_r_trunc = hw_r + "\n  Type      : Router\n  Ls age    : 100\n"
    hw_n_trunc = hw_n + "\n  Type      : Network\n  Ls age    : 100\n"
    hw_lsdb = HuaweiAdapter().parse(hw_r_trunc, hw_n_trunc, None)
    assert all(r.router_id for r in hw_lsdb.router_lsas)
    assert all(n.address for n in hw_lsdb.network_lsas)
    hw_ids = {n["id"] for n in OSPFParser.build_topology(hw_lsdb)["nodes"]}
    assert "" not in hw_ids and "net-" not in hw_ids


def test_genie_cisco_and_junos_missing_ids_do_not_create_none_or_empty_nodes():
    from src.vendors.genie_cisco import GenieCiscoAdapter
    from src.vendors.genie_junos import GenieJunosAdapter

    gc = GenieCiscoAdapter.__new__(GenieCiscoAdapter)
    router_data = {
        "vrf": {
            "default": {
                "address_family": {
                    "ipv4": {
                        "instance": {
                            "1": {
                                "areas": {
                                    "0.0.0.0": {
                                        "database": {
                                            "lsa_types": {
                                                1: {
                                                    "lsas": {
                                                        "missing": {
                                                            "ospfv2": {
                                                                "header": {},
                                                                "body": {
                                                                    "router": {
                                                                        "links": {}
                                                                    }
                                                                },
                                                            }
                                                        },
                                                        "valid": {
                                                            "lsa_id": "10.0.0.1",
                                                            "adv_router": "10.0.0.1",
                                                            "ospfv2": {
                                                                "header": {},
                                                                "body": {
                                                                    "router": {
                                                                        "links": {
                                                                            1: {
                                                                                "type": "point-to-point",
                                                                                "topologies": {
                                                                                    0: {
                                                                                        "metric": 10
                                                                                    }
                                                                                },
                                                                            }
                                                                        }
                                                                    }
                                                                },
                                                            },
                                                        },
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    network_data = {
        "vrf": {
            "default": {
                "address_family": {
                    "ipv4": {
                        "instance": {
                            "1": {
                                "areas": {
                                    "0.0.0.0": {
                                        "database": {
                                            "lsa_types": {
                                                2: {
                                                    "lsas": {
                                                        "missing": {
                                                            "ospfv2": {
                                                                "header": {},
                                                                "body": {"network": {}},
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    lsdb = gc.from_genie(router_data, network_data, None)
    assert [r.router_id for r in lsdb.router_lsas] == ["10.0.0.1"]
    assert lsdb.router_lsas[0].links == []
    assert lsdb.network_lsas == []

    gj = GenieJunosAdapter.__new__(GenieJunosAdapter)
    gj._lsas_by_area = lambda raw, name, required: [
        (
            "0.0.0.0",
            [
                {"lsa-type": "Router", "ospf-router-lsa": {"ospf-link": []}},
                {
                    "lsa-type": "Router",
                    "advertising-router": "10.0.0.1",
                    "ospf-router-lsa": {
                        "ospf-link": [{"link-type-name": "PointToPoint", "metric": 10}]
                    },
                },
                {
                    "lsa-type": "Network",
                    "ospf-network-lsa": {"attached-router": [None, ""]},
                },
                {
                    "lsa-type": "Network",
                    "lsa-id": "192.168.1.1",
                    "advertising-router": "10.0.0.1",
                    "ospf-network-lsa": {
                        "address-mask": "255.255.255.0",
                        "attached-router": [None, "", "10.0.0.1"],
                    },
                },
            ],
        )
    ]
    j_lsdb = gj.parse("r", "n", None)
    assert [r.router_id for r in j_lsdb.router_lsas] == ["10.0.0.1"]
    assert j_lsdb.router_lsas[0].links == []
    assert [n.address for n in j_lsdb.network_lsas] == ["192.168.1.1"]
    assert j_lsdb.network_lsas[0].attached == ["10.0.0.1"]


def test_genie_cisco_own_router_id_filters_vrf_and_process_id() -> None:
    from src.vendors.genie_cisco import GenieCiscoAdapter

    mixed = (
        "OSPF Router with ID (10.9.9.9) (Process ID 1) (VRF red)\n"
        "OSPF Router with ID (10.0.0.1) (Process ID 1)\n"
    )
    assert GenieCiscoAdapter._own_router_id(mixed, "1") == "10.0.0.1"
    assert GenieCiscoAdapter._own_router_id(mixed, "2") is None

    vrf_only = "OSPF Router with ID (10.9.9.9) (Process ID 1) (VRF red)\n"
    assert GenieCiscoAdapter._own_router_id(vrf_only, None) is None


def test_huawei_scan_resets_area_on_new_process_banner() -> None:
    from src.vendors.huawei import HuaweiAdapter

    raw = """OSPF Process 1 with Router ID 10.0.0.1
Area: 0.0.0.1
Type : Router
Ls id : 10.0.0.1
Adv rtr : 10.0.0.1
OSPF Process 2 with Router ID 10.0.0.2
Type : Router
Ls id : 10.0.0.2
Adv rtr : 10.0.0.2
"""
    lsas, _procs, _own = HuaweiAdapter._scan(raw)
    assert len(lsas) == 2
    assert lsas[0].area == "0.0.0.1"
    assert lsas[1].area == "n/a"


def test_cisco_style_parses_maxage_with_space() -> None:
    from src.vendors.cisco_style import CiscoStyleTextAdapter

    raw = """OSPF Router with ID (10.0.0.1) (Process ID 1)

                Router Link States (Area 0.0.0.0)

  LS age: MAXAGE (3600)
  Options: (No TOS-capability, DC)
  LS Type: Router Links
  Link State ID: 10.0.0.1
  Advertising Router: 10.0.0.1
  LS Seq Number: 0x80000001
  Number of Links: 0
"""
    lsdb = CiscoStyleTextAdapter("vyos").parse(raw, "", None)
    assert len(lsdb.router_lsas) == 1
    assert lsdb.router_lsas[0].age == 3600


def test_dotted_mask_rejects_non_mask_ips_and_hostmasks() -> None:
    from src.vendors.base import dotted_mask

    assert dotted_mask("/24") == "255.255.255.0"
    assert dotted_mask("24") == "255.255.255.0"
    assert dotted_mask("0") == "0.0.0.0"
    assert dotted_mask("32") == "255.255.255.255"
    assert dotted_mask("255.255.255.0") == "255.255.255.0"
    assert dotted_mask("255.255.255.255") == "255.255.255.255"
    assert dotted_mask("0.0.0.0") == "0.0.0.0"

    for bad in ("10.1.2.3", "255.0.255.0", "0.0.0.255", "::1", "/33", "not-a-mask"):
        assert dotted_mask(bad) is None, bad
