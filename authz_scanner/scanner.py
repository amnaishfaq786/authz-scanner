"""
Orchestrates a full scan: for every endpoint in the spec, for every
identity that legitimately owns an object of that type, replay the
request as the owner (baseline) and as every other identity (test),
diff the results, and collect classified Findings.
"""

from __future__ import annotations

from authz_scanner import classifier
from authz_scanner.differ import compare
from authz_scanner.models import Endpoint, Finding, Identity, VulnClass
from authz_scanner.replayer import Replayer
from authz_scanner.spec_parser import resolve_endpoint


class Scanner:
    def __init__(self, replayer: Replayer, identities: list[Identity]):
        self.replayer = replayer
        self.identities = identities
        self.findings: list[Finding] = []

    def _identities_by_name(self) -> dict[str, Identity]:
        return {identity.name: identity for identity in self.identities}

    def run_bola_sweep(self, endpoint_templates: list[Endpoint]) -> list[Finding]:
        by_name = self._identities_by_name()

        for template in endpoint_templates:
            if not template.object_id_params:
                continue  # no object id to attack, not a BOLA candidate

            for owner in self.identities:
                if not owner.owned_object_ids:
                    continue

                # Map this endpoint's id params to the owner's known
                # object ids by parameter name, not position, so an
                # endpoint with e.g. both userId and invoiceId never
                # gets the wrong id substituted into the wrong slot.
                object_id_values = {
                    name: owner.owned_object_ids[name]
                    for name in template.object_id_params
                    if name in owner.owned_object_ids
                }
                if len(object_id_values) < len(template.object_id_params):
                    continue  # owner doesn't have a known id for every required param

                resolved = resolve_endpoint(template, object_id_values)
                resolved.owning_identity = owner.name

                baseline = self.replayer.probe(resolved, owner)
                if not (200 <= baseline.status_code < 300):
                    continue  # owner couldn't even access their own object, skip

                for attacker_name, attacker in by_name.items():
                    if attacker_name == owner.name:
                        continue

                    test = self.replayer.probe(resolved, attacker)
                    verdict = compare(
                        baseline.status_code, baseline.response_body,
                        test.status_code, test.response_body,
                    )
                    if verdict.is_unauthorized_access:
                        self.findings.append(
                            classifier.classify_bola(baseline, test, verdict, owner.name)
                        )

        return [f for f in self.findings if f.vuln_class == VulnClass.BOLA]

    def run_bfla_sweep(
        self,
        endpoint_templates: list[Endpoint],
        privileged_identity_name: str,
        object_id_values: dict[str, str],
    ) -> list[Finding]:
        """
        Tests whether low-privilege identities can call operations that
        should require the privileged identity -- independent of object
        ownership. Typically run against admin-only or state-changing
        endpoints (user management, role changes, deletions).
        """
        by_name = self._identities_by_name()
        privileged = by_name.get(privileged_identity_name)
        if privileged is None:
            return []

        new_findings: list[Finding] = []

        for template in endpoint_templates:
            resolved = resolve_endpoint(template, object_id_values)

            # Test the non-privileged identities BEFORE the privileged
            # baseline. For destructive methods (DELETE, etc.) calling
            # the privileged identity first would consume/delete the
            # resource and make a genuine vulnerability look like a 404
            # on the later "attack" attempts -- a false negative.
            test_results = {
                name: self.replayer.probe(resolved, identity)
                for name, identity in by_name.items()
                if name != privileged_identity_name
            }

            baseline = self.replayer.probe(resolved, privileged)

            for name, test in test_results.items():
                if 200 <= test.status_code < 300:
                    finding = classifier.classify_bfla(
                        baseline, test,
                        f"Non-privileged identity '{name}' received {test.status_code} "
                        f"on an operation expected to require '{privileged_identity_name}'",
                    )
                    new_findings.append(finding)

        self.findings.extend(new_findings)
        return new_findings

    def run_mass_assignment_probe(
        self,
        template: Endpoint,
        identity_name: str,
        object_id_values: dict[str, str],
        legitimate_body: dict,
        privileged_fields: dict,
    ) -> list[Finding]:
        """
        Sends a request body containing extra fields the identity should
        not be able to set (e.g. role, isAdmin, accountBalance) and
        checks whether the response reflects them as accepted.
        """
        by_name = self._identities_by_name()
        identity = by_name.get(identity_name)
        if identity is None:
            return []

        resolved = resolve_endpoint(template, object_id_values)
        baseline = self.replayer.probe(resolved, identity, body=legitimate_body)

        tampered_body = {**legitimate_body, **privileged_fields}
        test = self.replayer.probe(resolved, identity, body=tampered_body)

        accepted_fields = []
        if isinstance(test.response_body, dict):
            for field_name, field_value in privileged_fields.items():
                if test.response_body.get(field_name) == field_value:
                    accepted_fields.append(field_name)

        if not accepted_fields:
            return []

        finding = classifier.classify_mass_assignment(baseline, test, accepted_fields)
        self.findings.append(finding)
        return [finding]
