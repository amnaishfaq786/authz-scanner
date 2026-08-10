"""
Command-line interface.

Example:
    python -m authz_scanner.cli \\
        --spec examples/crapi_openapi.json \\
        --base-url http://localhost:8888 \\
        --identities examples/identities.json \\
        --out report.md
"""

from __future__ import annotations

import argparse
import json
import sys

from authz_scanner.models import Identity
from authz_scanner.replayer import Replayer
from authz_scanner.report import render_json, render_markdown
from authz_scanner.scanner import Scanner
from authz_scanner.spec_parser import extract_endpoints, load_spec
from authz_scanner.traffic_import import load_endpoints_from_traffic


def load_identities(path: str) -> list[Identity]:
    with open(path) as fh:
        raw = json.load(fh)
    return [
        Identity(
            name=item["name"],
            role_rank=item.get("role_rank", 0),
            headers=item.get("headers", {}),
            cookies=item.get("cookies", {}),
            owned_object_ids=item.get("owned_object_ids", {}),
        )
        for item in raw
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-identity API authorization scanner")
    parser.add_argument("--spec", default=None, help="Path to OpenAPI spec (json or yaml)")
    parser.add_argument(
        "--traffic-import", default=None,
        help="Path to a Burp Suite XML export or ZAP JSON export, used instead of --spec",
    )
    parser.add_argument(
        "--traffic-source", default="auto", choices=["auto", "burp", "zap"],
        help="Format of --traffic-import file. Default: auto-detect",
    )
    parser.add_argument("--base-url", required=True, help="Base URL of the running target API")
    parser.add_argument("--identities", required=True, help="Path to identities.json")
    parser.add_argument("--out", default="report.md", help="Output report path (markdown)")
    parser.add_argument("--json-out", default=None, help="Optional path to also write JSON findings")
    parser.add_argument("--target-name", default=None, help="Display name for the report title")
    parser.add_argument(
        "--privileged-identity", default=None,
        help="Name of the identity considered privileged/admin, used for the BFLA sweep",
    )
    parser.add_argument(
        "--bfla-object-ids", default=None,
        help='JSON object of path-param values to use for the BFLA sweep, e.g. \'{"userId": "1001"}\'',
    )
    parser.add_argument(
        "--mass-assignment-probe", default=None,
        help=(
            "JSON object describing one mass assignment probe: "
            '\'{"operation_id": "updateInvoice", "identity": "user_a", '
            '"object_ids": {"invoiceId": "5001"}, '
            '"legitimate_body": {"note": "hi"}, '
            '"privileged_fields": {"is_paid": true}}\''
        ),
    )
    args = parser.parse_args(argv)

    if not args.spec and not args.traffic_import:
        print("Provide either --spec or --traffic-import.", file=sys.stderr)
        return 1
    if args.spec and args.traffic_import:
        print("Provide only one of --spec or --traffic-import, not both.", file=sys.stderr)
        return 1

    if args.spec:
        spec = load_spec(args.spec)
        endpoints = extract_endpoints(spec)
    else:
        endpoints = load_endpoints_from_traffic(args.traffic_import, source=args.traffic_source)

    identities = load_identities(args.identities)

    if len(identities) < 2:
        print("Need at least 2 identities to test cross-identity authorization.", file=sys.stderr)
        return 1

    replayer = Replayer(base_url=args.base_url)
    scanner = Scanner(replayer, identities)

    print(f"Loaded {len(endpoints)} endpoints, {len(identities)} identities")
    print("Running BOLA sweep...")
    bola_findings = scanner.run_bola_sweep(endpoints)
    print(f"BOLA sweep complete: {len(bola_findings)} findings")

    if args.privileged_identity and args.bfla_object_ids:
        print("Running BFLA sweep...")
        object_id_values = json.loads(args.bfla_object_ids)
        # Only test state-changing endpoints against the BFLA sweep --
        # a read-only GET being reachable by every role is rarely the issue;
        # it's admin-style writes (delete, role change, etc.) that matter.
        state_changing = [e for e in endpoints if e.is_state_changing]
        bfla_findings = scanner.run_bfla_sweep(
            state_changing, args.privileged_identity, object_id_values
        )
        print(f"BFLA sweep complete: {len(bfla_findings)} findings")

    if args.mass_assignment_probe:
        print("Running mass assignment probe...")
        cfg = json.loads(args.mass_assignment_probe)
        template = next(
            (e for e in endpoints if e.operation_id == cfg["operation_id"]), None
        )
        if template is None:
            print(f"No endpoint with operationId {cfg['operation_id']!r} found, skipping", file=sys.stderr)
        else:
            ma_findings = scanner.run_mass_assignment_probe(
                template,
                cfg["identity"],
                cfg["object_ids"],
                cfg["legitimate_body"],
                cfg["privileged_fields"],
            )
            print(f"Mass assignment probe complete: {len(ma_findings)} findings")

    replayer.close()

    target_name = args.target_name or args.base_url
    report_md = render_markdown(scanner.findings, target_name)
    with open(args.out, "w") as fh:
        fh.write(report_md)
    print(f"Report written to {args.out}")

    if args.json_out:
        with open(args.json_out, "w") as fh:
            json.dump(render_json(scanner.findings), fh, indent=2)
        print(f"JSON findings written to {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
