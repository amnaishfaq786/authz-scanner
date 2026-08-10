"""
Parses an OpenAPI 3.x spec into a flat list of Endpoint objects,
identifying which path parameters look like object identifiers
(the parameters an attacker would tamper with to attempt BOLA).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from authz_scanner.models import Endpoint

STATE_CHANGING_METHODS = {"post", "put", "patch", "delete"}

# Parameter names that strongly suggest an object identifier rather than
# a filter, page number, or other non-ownership parameter.
ID_PARAM_PATTERN = re.compile(
    r"(id|uuid|guid|_id|Id|ID)$|^(id|uuid|guid)$"
)


def load_spec(path: str) -> dict[str, Any]:
    text = Path(path).read_text()
    if path.endswith((".yaml", ".yml")):
        return yaml.safe_load(text)
    return json.loads(text)


def _looks_like_object_id(param_name: str) -> bool:
    return bool(ID_PARAM_PATTERN.search(param_name))


def extract_endpoints(spec: dict[str, Any]) -> list[Endpoint]:
    """
    Walk every path + method in the spec and produce one Endpoint template
    per operation. Object id params are left unresolved here (None) --
    the caller is responsible for substituting concrete values per
    identity via resolve_endpoint().
    """
    endpoints: list[Endpoint] = []
    paths = spec.get("paths", {})

    for path_template, path_item in paths.items():
        path_level_params = path_item.get("parameters", [])

        for method, operation in path_item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            if not isinstance(operation, dict):
                continue

            op_params = operation.get("parameters", []) + path_level_params
            object_id_param_names = [
                p["name"]
                for p in op_params
                if p.get("in") == "path" and _looks_like_object_id(p["name"])
            ]

            request_body_schema = None
            if "requestBody" in operation:
                content = operation["requestBody"].get("content", {})
                json_content = content.get("application/json", {})
                request_body_schema = json_content.get("schema")

            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path_template=path_template,
                    resolved_path=path_template,  # resolved later
                    object_id_params={name: "" for name in object_id_param_names},
                    operation_id=operation.get("operationId"),
                    is_state_changing=method.lower() in STATE_CHANGING_METHODS,
                    request_body_schema=request_body_schema,
                )
            )

    return endpoints


def resolve_endpoint(endpoint: Endpoint, object_id_values: dict[str, str]) -> Endpoint:
    """
    Return a copy of endpoint with path parameters substituted for
    concrete object id values, e.g. /users/{userId} -> /users/42.
    Only substitutes keys present in endpoint.object_id_params.
    """
    resolved_path = endpoint.path_template
    resolved_ids: dict[str, str] = {}

    for param_name in endpoint.object_id_params:
        value = object_id_values.get(param_name)
        if value is None:
            continue
        resolved_path = resolved_path.replace(f"{{{param_name}}}", str(value))
        resolved_ids[param_name] = str(value)

    return Endpoint(
        method=endpoint.method,
        path_template=endpoint.path_template,
        resolved_path=resolved_path,
        object_id_params=resolved_ids,
        operation_id=endpoint.operation_id,
        is_state_changing=endpoint.is_state_changing,
        request_body_schema=endpoint.request_body_schema,
    )
