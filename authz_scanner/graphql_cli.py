"""
Command-line interface for the GraphQL BOLA sweep.

Example:
    python -m authz_scanner.graphql_cli \\
        --endpoint http://localhost:8889/graphql \\
        --operations examples/graphql_operations.json \\
        --identities examples/graphql_identities.json \\
        --out graphql_report.md
"""

from __future__ import annotations

import argparse
import json

from authz_scanner.cli import load_identities
from authz_scanner.graphql_operations import load_operations
from authz_scanner.graphql_replayer import GraphQLReplayer
from authz_scanner.graphql_scanner import GraphQLScanner
from authz_scanner.report import render_json, render_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GraphQL authorization scanner (BOLA sweep)")
    parser.add_argument("--endpoint", required=True, help="GraphQL endpoint URL, e.g. http://host/graphql")
    parser.add_argument("--operations", required=True, help="Path to operations manifest JSON")
    parser.add_argument("--identities", required=True, help="Path to identities JSON")
    parser.add_argument("--out", default="graphql_report.md")
    parser.add_argument("--json-out", default=None)
    parser.add_argument("--target-name", default=None)
    args = parser.parse_args(argv)

    operations = load_operations(args.operations)
    identities = load_identities(args.identities)

    replayer = GraphQLReplayer(endpoint_url=args.endpoint)
    scanner = GraphQLScanner(replayer, identities)

    print(f"Loaded {len(operations)} operations, {len(identities)} identities")
    findings = scanner.run_bola_sweep(operations)
    print(f"GraphQL BOLA sweep complete: {len(findings)} findings")

    replayer.close()

    target_name = args.target_name or args.endpoint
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
