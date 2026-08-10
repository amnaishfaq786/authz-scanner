from authz_scanner.differ import compare


def test_denied_access_is_not_flagged():
    verdict = compare(200, {"id": 1, "email": "a@x.com"}, 403, {"error": "forbidden"})
    assert verdict.is_unauthorized_access is False


def test_404_is_not_flagged():
    verdict = compare(200, {"id": 1, "email": "a@x.com"}, 404, {"error": "not found"})
    assert verdict.is_unauthorized_access is False


def test_empty_2xx_body_is_not_flagged():
    verdict = compare(200, {"id": 1, "email": "a@x.com"}, 200, {})
    assert verdict.is_unauthorized_access is False


def test_high_structural_overlap_2xx_is_flagged_as_leak():
    baseline = {"id": 1, "email": "owner@x.com", "balance": 500}
    leaked = {"id": 1, "email": "owner@x.com", "balance": 500}
    verdict = compare(200, baseline, 200, leaked)
    assert verdict.is_unauthorized_access is True
    assert "email" in verdict.leaked_fields
    assert "balance" in verdict.leaked_fields


def test_low_structural_overlap_is_not_flagged():
    baseline = {"id": 1, "email": "owner@x.com", "balance": 500}
    unrelated = {"status": "ok"}
    verdict = compare(200, baseline, 200, unrelated)
    assert verdict.is_unauthorized_access is False


def test_non_json_matching_body_is_flagged():
    verdict = compare(200, "raw owner content", 200, "raw owner content")
    assert verdict.is_unauthorized_access is True


def test_5xx_on_test_is_not_flagged():
    verdict = compare(200, {"id": 1}, 500, {"error": "server error"})
    assert verdict.is_unauthorized_access is False
