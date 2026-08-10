"""Renders a list of Findings into a markdown security report."""

from __future__ import annotations

from datetime import datetime, timezone

from authz_scanner.models import Finding, Severity

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def render_markdown(findings: list[Finding], target_name: str) -> str:
    findings_sorted = sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity])
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        f"# Authorization Testing Report: {target_name}",
        "",
        f"Generated: {generated_at}",
        f"Total findings: {len(findings_sorted)}",
        "",
        "## Summary by Severity",
        "",
    ]

    counts: dict[Severity, int] = {}
    for f in findings_sorted:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
        if sev in counts:
            lines.append(f"- {sev.value}: {counts[sev]}")

    lines += ["", "## Findings", ""]

    for i, f in enumerate(findings_sorted, start=1):
        lines += [
            f"### {i}. [{f.severity.value}] {f.vuln_class.value} on {f.endpoint.method} {f.endpoint.resolved_path}",
            "",
            f"- Attacking identity: `{f.attacking_identity}`",
        ]
        if f.victim_identity:
            lines.append(f"- Victim identity: `{f.victim_identity}`")
        lines += [
            f"- Baseline status: {f.baseline_result.status_code}",
            f"- Test status: {f.test_result.status_code}",
            f"- Evidence: {f.evidence}",
        ]
        if f.leaked_fields:
            lines.append(f"- Sensitive fields exposed: {', '.join(f.leaked_fields)}")
        lines.append("")

    if not findings_sorted:
        lines.append("No authorization issues detected in this run.")

    return "\n".join(lines)


def render_json(findings: list[Finding]) -> list[dict]:
    return [f.to_dict() for f in findings]
