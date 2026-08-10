"""Core data models used across the scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class VulnClass(str, Enum):
    BOLA = "Broken Object Level Authorization"
    BFLA = "Broken Function Level Authorization"
    MASS_ASSIGNMENT = "Mass Assignment"
    NONE = "No Issue Detected"


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


@dataclass
class Identity:
    """Represents one credential set / role to test requests under."""

    name: str
    role_rank: int  # lower rank = lower privilege. Used to decide "should this identity see this data".
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    # Maps path-parameter name -> the concrete object id this identity
    # legitimately owns for that parameter, e.g. {"userId": "1001", "invoiceId": "5001"}.
    # Keyed by name (not positional) so endpoints with multiple different
    # id params never get mismatched values.
    owned_object_ids: dict[str, str] = field(default_factory=dict)


@dataclass
class Endpoint:
    """A single API operation discovered from the spec, parameterized with a concrete object id."""

    method: str
    path_template: str  # e.g. /users/{userId}/invoices/{invoiceId}
    resolved_path: str  # e.g. /users/42/invoices/1001
    object_id_params: dict[str, str]  # e.g. {"userId": "42", "invoiceId": "1001"}
    owning_identity: Optional[str] = None  # identity name that legitimately owns this resolved object, if known
    operation_id: Optional[str] = None
    is_state_changing: bool = False  # POST/PUT/PATCH/DELETE
    request_body_schema: Optional[dict[str, Any]] = None


@dataclass
class ProbeResult:
    """The raw result of replaying one endpoint under one identity."""

    endpoint: Endpoint
    identity: Identity
    status_code: int
    response_body: Any
    response_headers: dict[str, str]
    elapsed_ms: float
    error: Optional[str] = None


@dataclass
class Finding:
    """A classified authorization finding, ready for reporting."""

    vuln_class: VulnClass
    severity: Severity
    endpoint: Endpoint
    attacking_identity: str
    victim_identity: Optional[str]
    evidence: str
    baseline_result: ProbeResult
    test_result: ProbeResult
    leaked_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vuln_class": self.vuln_class.value,
            "severity": self.severity.value,
            "method": self.endpoint.method,
            "path": self.endpoint.resolved_path,
            "attacking_identity": self.attacking_identity,
            "victim_identity": self.victim_identity,
            "evidence": self.evidence,
            "leaked_fields": self.leaked_fields,
            "baseline_status": self.baseline_result.status_code,
            "test_status": self.test_result.status_code,
        }
