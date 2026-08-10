"""
Replays a resolved Endpoint under a given Identity and captures a
normalized ProbeResult. This is the only module that talks to the
network -- everything downstream operates on ProbeResult objects.
"""

from __future__ import annotations

import time
from typing import Any, Optional

import httpx

from authz_scanner.models import Endpoint, Identity, ProbeResult


class Replayer:
    def __init__(self, base_url: str, timeout: float = 10.0, verify_tls: bool = True):
        self.base_url = base_url.rstrip("/")
        self.client = httpx.Client(timeout=timeout, verify=verify_tls)

    def close(self) -> None:
        self.client.close()

    def probe(
        self,
        endpoint: Endpoint,
        identity: Identity,
        body: Optional[dict[str, Any]] = None,
    ) -> ProbeResult:
        url = f"{self.base_url}{endpoint.resolved_path}"
        start = time.perf_counter()
        try:
            response = self.client.request(
                endpoint.method,
                url,
                headers=identity.headers,
                cookies=identity.cookies,
                json=body if endpoint.is_state_changing else None,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000

            try:
                parsed_body: Any = response.json()
            except ValueError:
                parsed_body = response.text

            return ProbeResult(
                endpoint=endpoint,
                identity=identity,
                status_code=response.status_code,
                response_body=parsed_body,
                response_headers=dict(response.headers),
                elapsed_ms=elapsed_ms,
            )
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return ProbeResult(
                endpoint=endpoint,
                identity=identity,
                status_code=0,
                response_body=None,
                response_headers={},
                elapsed_ms=elapsed_ms,
                error=str(exc),
            )

    def probe_all_identities(
        self,
        endpoint: Endpoint,
        identities: list[Identity],
        body: Optional[dict[str, Any]] = None,
    ) -> list[ProbeResult]:
        return [self.probe(endpoint, identity, body) for identity in identities]
