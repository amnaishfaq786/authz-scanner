"""
Runs the same owner-baseline-vs-other-identities BOLA sweep as the
REST scanner, but over a GraphQL operations manifest instead of an
OpenAPI spec. Reuses authz_scanner.differ.compare so GraphQL and REST
findings are detected with identical logic and land in the same
report format.
"""

from __future__ import annotations

from authz_scanner import classifier
from authz_scanner.differ import compare
from authz_scanner.graphql_operations import GraphQLOperation
from authz_scanner.graphql_replayer import GraphQLReplayer
from authz_scanner.models import Finding, Identity


class GraphQLScanner:
    def __init__(self, replayer: GraphQLReplayer, identities: list[Identity]):
        self.replayer = replayer
        self.identities = identities
        self.findings: list[Finding] = []

    def run_bola_sweep(self, operations: list[GraphQLOperation]) -> list[Finding]:
        by_name = {identity.name: identity for identity in self.identities}

        for operation in operations:
            if not operation.id_variables:
                continue  # nothing to substitute, not a BOLA candidate

            for owner in self.identities:
                if not all(v in owner.owned_object_ids for v in operation.id_variables):
                    continue  # owner doesn't have a known id for every required variable

                variables = {
                    **operation.static_variables,
                    **{v: owner.owned_object_ids[v] for v in operation.id_variables},
                }

                baseline = self.replayer.probe(operation, owner, variables)
                if not (200 <= baseline.status_code < 300):
                    continue

                for attacker_name, attacker in by_name.items():
                    if attacker_name == owner.name:
                        continue

                    test = self.replayer.probe(operation, attacker, variables)
                    verdict = compare(
                        baseline.status_code, baseline.response_body,
                        test.status_code, test.response_body,
                    )
                    if verdict.is_unauthorized_access:
                        self.findings.append(
                            classifier.classify_bola(baseline, test, verdict, owner.name)
                        )

        return self.findings
