"""
Compares a baseline (authorized owner) response against a test
(different identity) response for the same resolved object, and
decides whether unauthorized access occurred.

Naive status-code comparison produces both false positives (a 200
that returns an empty/redacted object is not a leak) and false
negatives (some APIs return 200 with an error payload). This module
does structural, field-level comparison instead.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

# Fields whose presence in a cross-identity response body is a strong
# signal of a genuine data leak rather than a harmless echo.
SENSITIVE_FIELD_HINTS = {
    "email", "phone", "ssn", "address", "balance", "token", "password",
    "creditcard", "credit_card", "card_number", "dob", "date_of_birth",
    "account_number", "iban", "salary", "national_id", "passport",
}

DENIAL_STATUS_CODES = {401, 403, 404, 400}


@dataclass
class DiffVerdict:
    is_unauthorized_access: bool
    reason: str
    leaked_fields: list[str]


def _flatten_keys(obj: Any, prefix: str = "") -> set[str]:
    """Flatten a JSON-like structure into a set of dotted key paths."""
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else k
            keys.add(path)
            keys |= _flatten_keys(v, path)
    elif isinstance(obj, list):
        for item in obj[:5]:  # cap to avoid blowup on large arrays
            keys |= _flatten_keys(item, prefix)
    return keys


def _looks_sensitive(key_path: str) -> bool:
    last_segment = key_path.rsplit(".", 1)[-1].lower()
    return any(hint in last_segment for hint in SENSITIVE_FIELD_HINTS)


def compare(
    baseline_status: int,
    baseline_body: Any,
    test_status: int,
    test_body: Any,
) -> DiffVerdict:
    """
    baseline = the response the resource owner gets (expected: success, real data)
    test     = the response a *different* identity got when requesting the same object

    A finding is raised when the test identity received a successful
    response (2xx) carrying structurally similar, non-empty content to
    the baseline -- i.e. they got the real data they should not have.
    """
    # If the test identity was properly denied, there's nothing to report.
    if test_status in DENIAL_STATUS_CODES:
        return DiffVerdict(False, "Access correctly denied", [])

    # If the test identity did not get a successful response at all,
    # treat as no access (covers 5xx, redirects, etc. -- not a leak).
    if not (200 <= test_status < 300):
        return DiffVerdict(False, f"Non-success status {test_status}, not a leak", [])

    # Test succeeded (2xx). Now decide whether it actually returned the
    # owner's real data, or just an empty / generic / redacted shell.
    if test_body in (None, "", {}, []):
        return DiffVerdict(False, "2xx but empty body, likely soft-denied", [])

    baseline_keys = _flatten_keys(baseline_body)
    test_keys = _flatten_keys(test_body)

    if not baseline_keys:
        # Baseline wasn't a structured object (e.g. plain text) -- fall back
        # to a straightforward equality check.
        is_leak = baseline_status // 100 == 2 and test_body == baseline_body
        return DiffVerdict(
            is_leak,
            "Non-JSON response matched baseline content" if is_leak else "No structural match",
            [],
        )

    shared_keys = baseline_keys & test_keys
    overlap_ratio = len(shared_keys) / max(len(baseline_keys), 1)

    # High structural overlap with the owner's response shape, on a 2xx,
    # for an identity that isn't the owner, is the core BOLA signal.
    if overlap_ratio >= 0.6:
        leaked = sorted(k for k in shared_keys if _looks_sensitive(k))
        reason = (
            f"Test identity received a {test_status} response sharing "
            f"{overlap_ratio:.0%} of the owner's response structure"
        )
        return DiffVerdict(True, reason, leaked)

    return DiffVerdict(
        False,
        f"Only {overlap_ratio:.0%} structural overlap with owner response, likely a different/generic object",
        [],
    )
