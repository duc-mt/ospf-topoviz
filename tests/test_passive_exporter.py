"""Unit tests for the optional self-hosted passive FRR sidecar exporter."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from src.realtime.ingest import lsdb_from_payload


def test_frr_json_lsdb_converts_to_valid_ingest_payload() -> None:
    from passive.exporter import frr_json_to_ingest_payload

    frr_router_json = {
        "routerId": "10.0.0.99",
        "areas": {
            "0.0.0.0": {
                "routerLinkStates": [
                    {
                        "lsaType": "router-LSA",
                        "linkStateId": "10.0.0.1",
                        "advertisingRouter": "10.0.0.1",
                        "lsaAge": 120,
                        "lsaSeqNumber": "0x80000002",
                        "routerLsaFlags": {"abr": True, "asbr": False},
                        "links": [
                            {
                                "linkType": "point-to-point",
                                "neighborRouterId": "10.0.0.2",
                                "routerInterfaceAddress": "10.12.0.1",
                                "metric": 10,
                            },
                            {
                                "linkType": "stub",
                                "network": "10.99.0.0",
                                "mask": "255.255.255.0",
                                "metric": 1,
                            },
                        ],
                    }
                ]
            }
        },
    }
    frr_network_json = {
        "areas": {
            "0.0.0.0": {
                "networkLinkStates": [
                    {
                        "linkStateId": "192.168.1.1",
                        "advertisingRouter": "10.0.0.1",
                        "networkMask": "255.255.255.0",
                        "attachedRouters": ["10.0.0.1", "10.0.0.2"],
                        "lsaAge": 60,
                    }
                ]
            }
        }
    }
    payload = frr_json_to_ingest_payload(frr_router_json, frr_network_json)
    lsdb, _details, _meta = lsdb_from_payload(payload)
    assert len(lsdb.router_lsas) == 1
    assert lsdb.router_lsas[0].abr is True
    assert len(lsdb.network_lsas) == 1
    assert lsdb.network_lsas[0].attached == ["10.0.0.1", "10.0.0.2"]


def test_exporter_skips_post_when_lsdb_unchanged() -> None:
    from passive.exporter import PassiveExporter

    sample_router = {
        "areas": {
            "0.0.0.0": {
                "routerLinkStates": [
                    {
                        "linkStateId": "10.0.0.1",
                        "advertisingRouter": "10.0.0.1",
                        "links": [],
                    }
                ]
            }
        }
    }
    exp = PassiveExporter(ingest_url="http://127.0.0.1:8080/api/ingest/lsdb")
    resp = MagicMock()
    resp.status = 200
    resp.__enter__.return_value = resp

    with patch("urllib.request.urlopen", return_value=resp) as mock_post:
        assert exp.push_if_changed(sample_router, {}) is True
        assert mock_post.call_count == 1
        # Identical LSDB hash -> skip duplicate HTTP push
        assert exp.push_if_changed(sample_router, {}) is False
        assert mock_post.call_count == 1


def test_exporter_ignores_lsa_age_ticks_but_pushes_on_maxage_flush() -> None:
    from passive.exporter import PassiveExporter

    def make_router(age: int) -> dict:
        return {
            "areas": {
                "0.0.0.0": {
                    "routerLinkStates": [
                        {
                            "linkStateId": "10.0.0.1",
                            "advertisingRouter": "10.0.0.1",
                            "lsaAge": age,
                            "links": [],
                        }
                    ]
                }
            }
        }

    exp = PassiveExporter(ingest_url="http://127.0.0.1:8080/api/ingest/lsdb")
    resp = MagicMock()
    resp.status = 200
    resp.__enter__.return_value = resp

    with patch("urllib.request.urlopen", return_value=resp) as mock_post:
        assert exp.push_if_changed(make_router(120), {}) is True
        assert mock_post.call_count == 1
        assert exp.push_if_changed(make_router(122), {}) is False
        assert exp.push_if_changed(make_router(124), {}) is False
        assert mock_post.call_count == 1
        assert exp.push_if_changed(make_router(3600), {}) is True
        assert mock_post.call_count == 2


def test_exporter_skips_empty_router_lsas() -> None:
    from passive.exporter import PassiveExporter

    exp = PassiveExporter(ingest_url="http://127.0.0.1:8080/api/ingest/lsdb")
    with patch("urllib.request.urlopen") as mock_post:
        assert exp.push_if_changed({"areas": {}}, {}) is False
        assert mock_post.call_count == 0


def test_exporter_parses_seq_virtual_links_and_external_cidr_and_metric_type() -> None:
    from passive.exporter import frr_json_to_ingest_payload
    from src.vendors.base import KIND_VIRTUAL, parse_seq

    frr_router = {
        "areas": {
            "0.0.0.0": {
                "routerLinkStates": [
                    {
                        "linkStateId": "10.0.0.1",
                        "advertisingRouter": "10.0.0.1",
                        "lsaSeqNumber": "0x80000002",
                        "lsaAge": 120,
                        "links": [
                            {
                                "linkType": "Virtual Link",
                                "neighborRouterId": "10.0.0.2",
                                "metric": 10,
                            }
                        ],
                    }
                ]
            }
        }
    }
    frr_network = {
        "areas": {
            "0.0.0.0": {
                "networkLinkStates": [
                    {
                        "linkStateId": "192.168.1.1",
                        "advertisingRouter": "10.0.0.1",
                        "networkMask": "255.255.255.0",
                        "attachedRouters": ["10.0.0.1", "10.0.0.2"],
                        "lsaSeqNumber": "0x80000003",
                        "lsaAge": 60,
                    }
                ]
            }
        }
    }
    frr_external = {
        "asExternalLinkStates": [
            {
                "advertisingRouter": "10.0.0.1",
                "network": "172.16.0.0",
                "networkMask": "255.255.0.0",
                "metric": 20,
                "metricType": "1",
                "forwardAddress": "0.0.0.0",
                "tag": 7,
                "lsaSeqNumber": "0x80000005",
                "lsaAge": 40,
            }
        ]
    }
    payload = frr_json_to_ingest_payload(frr_router, frr_network, frr_external)
    lsdb, _details, _meta = lsdb_from_payload(payload)
    assert lsdb.router_lsas[0].seq == parse_seq("0x80000002")
    assert lsdb.router_lsas[0].links[0].kind == KIND_VIRTUAL
    assert lsdb.network_lsas[0].seq == parse_seq("0x80000003")
    ext = lsdb.external_lsas[0]
    assert ext.prefix == "172.16.0.0/16"
    assert ext.metric_type == "E1"
    assert ext.seq == parse_seq("0x80000005")


def test_poll_interval_enforces_minimum_half_second() -> None:
    from passive.exporter import _poll_interval

    assert _poll_interval("0") == 0.5
    assert _poll_interval("0.1") == 0.5
    assert _poll_interval("-5") == 0.5
    assert _poll_interval("2.0") == 2.0
    assert _poll_interval("bad") == 2.0
