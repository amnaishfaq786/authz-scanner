from authz_scanner.spec_parser import extract_endpoints, resolve_endpoint

MINI_SPEC = {
    "paths": {
        "/users/{userId}/invoices/{invoiceId}": {
            "get": {
                "operationId": "getInvoice",
                "parameters": [
                    {"name": "userId", "in": "path"},
                    {"name": "invoiceId", "in": "path"},
                ],
            },
            "delete": {
                "operationId": "deleteInvoice",
                "parameters": [
                    {"name": "userId", "in": "path"},
                    {"name": "invoiceId", "in": "path"},
                ],
            },
        },
        "/health": {
            "get": {"operationId": "healthCheck", "parameters": []}
        },
    }
}


def test_extract_endpoints_finds_object_id_params():
    endpoints = extract_endpoints(MINI_SPEC)
    invoice_get = next(e for e in endpoints if e.operation_id == "getInvoice")
    assert set(invoice_get.object_id_params.keys()) == {"userId", "invoiceId"}


def test_extract_endpoints_skips_non_id_endpoints():
    endpoints = extract_endpoints(MINI_SPEC)
    health = next(e for e in endpoints if e.operation_id == "healthCheck")
    assert health.object_id_params == {}


def test_delete_is_marked_state_changing():
    endpoints = extract_endpoints(MINI_SPEC)
    delete_op = next(e for e in endpoints if e.operation_id == "deleteInvoice")
    assert delete_op.is_state_changing is True


def test_resolve_endpoint_substitutes_path_params():
    endpoints = extract_endpoints(MINI_SPEC)
    template = next(e for e in endpoints if e.operation_id == "getInvoice")
    resolved = resolve_endpoint(template, {"userId": "42", "invoiceId": "1001"})
    assert resolved.resolved_path == "/users/42/invoices/1001"
