"""
Replays a GraphQL operation under a given identity against a single
GraphQL endpoint (almost always POST /graphql). Produces the same
ProbeResult shape the REST replayer produces, so the existing differ
and classifier modules work unmodified on GraphQL responses too.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

from authz_scanner.graphql_operations import GraphQLOperation
from authz_scanner.models import Endpoint, Identity, ProbeResult


class GraphQLReplayer:
    def __init__(self, endpoint_url: str, timeout: float = 10.0, verify_tls: bool = True):
        self.endpoint_url = endpoint_url
        self.client = httpx.Client(timeout=timeout, verify=verify_tls)

    def close(self) -> None:
        self.client.close()

    def probe(
        self,
        operation: GraphQLOperation,
        identity: Identity,
        variables: dict[str, Any],
    ) -> ProbeResult:
        # Represent the GraphQL operation as an Endpoint so it plugs
        # into the same Finding/report plumbing as REST endpoints.
        pseudo_endpoint = Endpoint(
            method="POST",
            path_template="/graphql",
            resolved_path=f"/graphql#{operation.name}",
            object_id_params={k: str(v) for k, v in variables.items() if k in operation.id_variables},
            operation_id=operation.name,
            is_state_changing=operation.query.strip().lower().startswith("mutation"),
        )

        payload = {"query": operation.query, "variables": variables, "operationName": None}
        start = time.perf_counter()

        try:
            response = self.client.post(
                self.endpoint_url,
                json=payload,
                headers=identity.headers,
                cookies=identity.cookies,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000

            try:
                parsed_body: Any = response.json()
            except ValueError:
                parsed_body = response.text

            # GraphQL almost always returns HTTP 200 even on authz
            # failure, with the real signal inside the body: either an
            # "errors" array, or a null data field. Normalize that into
            # a synthetic status code so the existing differ (which
            # expects REST-style status semantics) still works correctly
            # instead of treating every GraphQL response as a 200 leak.
            effective_status = response.status_code
            if isinstance(parsed_body, dict):
                data_field = parsed_body.get("data")
                has_errors = bool(parsed_body.get("errors"))
                all_null_data = data_field is not None and all(
                    v is None for v in data_field.values()
                ) if isinstance(data_field, dict) else False

                if has_errors and (data_field is None or all_null_data):
                    effective_status = 403

            return ProbeResult(
                endpoint=pseudo_endpoint,
                identity=identity,
                status_code=effective_status,
                response_body=parsed_body.get("data") if isinstance(parsed_body, dict) else parsed_body,
                response_headers=dict(response.headers),
                elapsed_ms=elapsed_ms,
            )
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return ProbeResult(
                endpoint=pseudo_endpoint,
                identity=identity,
                status_code=0,
                response_body=None,
                response_headers={},
                elapsed_ms=elapsed_ms,
                error=str(exc),
            )
