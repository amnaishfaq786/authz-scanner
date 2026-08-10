from pathlib import Path

from authz_scanner.traffic_import import (
    CapturedRequest,
    captured_requests_to_endpoints,
    load_endpoints_from_traffic,
    parse_burp_xml,
    parse_zap_json,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_burp_xml_extracts_method_and_path():
    captured = parse_burp_xml(str(FIXTURES / "sample_burp_export.xml"))
    assert len(captured) == 3
    assert captured[0].method == "GET"
    assert captured[0].url == "/users/1001/profile"
    assert captured[2].method == "DELETE"


def test_burp_export_templatizes_integer_and_uuid_ids():
    endpoints = load_endpoints_from_traffic(str(FIXTURES / "sample_burp_export.xml"), source="burp")
    paths = {e.path_template for e in endpoints}
    assert "/users/{users_id}/profile" in paths
    assert "/orders/{orders_id}" in paths


def test_ids_from_different_resources_get_distinct_param_names():
    # /users/{id} and /invoices/{id} must NOT both produce a generic
    # "id0" -- that would make one identity's owned id for one resource
    # bleed into the other resource's id slot.
    endpoints = captured_requests_to_endpoints([
        CapturedRequest(method="GET", url="/users/1001", raw_id_values={}),
        CapturedRequest(method="GET", url="/invoices/5001", raw_id_values={}),
    ])
    user_ep = next(e for e in endpoints if e.path_template == "/users/{users_id}")
    invoice_ep = next(e for e in endpoints if e.path_template == "/invoices/{invoices_id}")
    assert set(user_ep.object_id_params.keys()) == {"users_id"}
    assert set(invoice_ep.object_id_params.keys()) == {"invoices_id"}
    assert user_ep.object_id_params.keys() != invoice_ep.object_id_params.keys()


def test_multiple_ids_in_one_path_get_distinct_names():
    endpoints = captured_requests_to_endpoints([
        CapturedRequest(method="GET", url="/users/1001/invoices/5001", raw_id_values={}),
    ])
    ep = endpoints[0]
    assert ep.path_template == "/users/{users_id}/invoices/{invoices_id}"
    assert set(ep.object_id_params.keys()) == {"users_id", "invoices_id"}


def test_burp_export_deduplicates_same_shaped_endpoint():
    # Both /users/1001/profile and /users/1002/profile should collapse
    # into a single /users/{users_id}/profile endpoint template.
    endpoints = load_endpoints_from_traffic(str(FIXTURES / "sample_burp_export.xml"), source="burp")
    profile_endpoints = [e for e in endpoints if e.path_template == "/users/{users_id}/profile"]
    assert len(profile_endpoints) == 1


def test_parse_zap_json_extracts_method_and_path():
    captured = parse_zap_json(str(FIXTURES / "sample_zap_export.json"))
    assert len(captured) == 3
    assert captured[0].method == "GET"
    assert captured[0].url == "/invoices/5001"
    assert captured[2].method == "PUT"


def test_zap_export_marks_put_as_state_changing():
    endpoints = load_endpoints_from_traffic(str(FIXTURES / "sample_zap_export.json"), source="zap")
    put_endpoint = next(e for e in endpoints if e.method == "PUT")
    assert put_endpoint.is_state_changing is True


def test_zap_export_detects_object_id_param():
    endpoints = load_endpoints_from_traffic(str(FIXTURES / "sample_zap_export.json"), source="zap")
    get_endpoint = next(e for e in endpoints if e.method == "GET")
    assert "invoices_id" in get_endpoint.object_id_params


def test_auto_source_detection_picks_burp_for_xml():
    endpoints = load_endpoints_from_traffic(str(FIXTURES / "sample_burp_export.xml"), source="auto")
    assert len(endpoints) > 0


def test_auto_source_detection_picks_zap_for_json():
    endpoints = load_endpoints_from_traffic(str(FIXTURES / "sample_zap_export.json"), source="auto")
    assert len(endpoints) > 0
