"""
Takes raw ProbeResults plus DiffVerdicts and produces classified
Finding objects, tagged as BOLA, BFLA, or Mass Assignment with a
severity rating. Keeping classification separate from detection lets
each vulnerability class have its own severity heuristics without
tangling the differ module.
"""

from __future__ import annotations

from authz_scanner.differ import DiffVerdict
from authz_scanner.models import Finding, Identity, ProbeResult, Severity, VulnClass


def _severity_for_bola(leaked_fields: list[str], is_state_changing: bool) -> Severity:
    if is_state_changing:
        return Severity.CRITICAL
    if leaked_fields:
        return Severity.HIGH
    return Severity.MEDIUM


def classify_bola(
    baseline: ProbeResult,
    test: ProbeResult,
    verdict: DiffVerdict,
    victim_identity: str,
) -> Finding:
    return Finding(
        vuln_class=VulnClass.BOLA,
        severity=_severity_for_bola(verdict.leaked_fields, test.endpoint.is_state_changing),
        endpoint=test.endpoint,
        attacking_identity=test.identity.name,
        victim_identity=victim_identity,
        evidence=verdict.reason,
        baseline_result=baseline,
        test_result=test,
        leaked_fields=verdict.leaked_fields,
    )


def classify_bfla(
    baseline: ProbeResult,
    test: ProbeResult,
    admin_only_reason: str,
) -> Finding:
    """
    BFLA: a low-privileged identity was able to successfully call an
    admin/privileged-only *function* (e.g. DELETE /users/{id} or
    POST /admin/*), independent of whose object it targeted.
    """
    return Finding(
        vuln_class=VulnClass.BFLA,
        severity=Severity.CRITICAL if test.endpoint.is_state_changing else Severity.HIGH,
        endpoint=test.endpoint,
        attacking_identity=test.identity.name,
        victim_identity=None,
        evidence=admin_only_reason,
        baseline_result=baseline,
        test_result=test,
    )


def classify_mass_assignment(
    baseline: ProbeResult,
    test: ProbeResult,
    injected_fields: list[str],
) -> Finding:
    """
    Mass assignment: fields sent in the request body that were never
    exposed in the schema/UI (e.g. "role": "admin", "isVerified": true)
    were nonetheless accepted and reflected back / applied server-side.
    """
    return Finding(
        vuln_class=VulnClass.MASS_ASSIGNMENT,
        severity=Severity.CRITICAL,
        endpoint=test.endpoint,
        attacking_identity=test.identity.name,
        victim_identity=None,
        evidence=f"Server accepted unexpected privileged fields: {', '.join(injected_fields)}",
        baseline_result=baseline,
        test_result=test,
        leaked_fields=injected_fields,
    )
