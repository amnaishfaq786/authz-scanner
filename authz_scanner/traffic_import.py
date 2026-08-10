"""
Discovers Endpoint templates from captured HTTP traffic instead of an
OpenAPI spec. This matters because most real-world targets, especially
during an actual client engagement, do not ship a clean, complete spec.
A tester can instead export their proxy history from Burp Suite or
OWASP ZAP and feed it in directly.

Supports:
  - Burp Suite XML export (Proxy > HTTP history > right-click > Save
    items, or the sitemap export)
  - OWASP ZAP JSON export (Report > Export Messages, or the ZAP API's
    messagesHar / message list endpoint)

Object-id path segments are inferred heuristically: any path segment
that looks like a bare integer, or a UUID, is treated as a candidate
object identifier and templated out, e.g.
  /api/orders/48213/items/9f1c...-uuid  ->  /api/orders/{id0}/items/{id1}
This mirrors how spec_parser.py flags "id-like" parameters from an
OpenAPI spec, so both input paths feed the same downstream scanner.
"""

from __future__ import annotations

import base64
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from authz_scanner.models import Endpoint

UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
INTEGER_PATTERN = re.compile(r"^\d+$")
# Mongo-style / generic long hex object ids (24+ hex chars), e.g. Mongo ObjectId
HEX_ID_PATTERN = re.compile(r"^[0-9a-fA-F]{20,}$")

STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class CapturedRequest:
    method: str
    url: str
    raw_id_values: dict[str, str]  # id0 -> "48213", etc, the concrete values seen in traffic


def _looks_like_object_id(segment: str) -> bool:
    return bool(
        INTEGER_PATTERN.match(segment)
        or UUID_PATTERN.match(segment)
        or HEX_ID_PATTERN.match(segment)
    )


def _sanitize_segment(segment: str) -> str:
    """Turn a path segment into a safe identifier fragment for param names."""
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", segment).strip("_").lower()
    return cleaned or "id"


def _templatize_path(path: str) -> tuple[str, dict[str, str]]:
    """
    Replace id-looking path segments with {name} placeholders, where
    name is derived from the preceding resource segment (e.g. "users"
    before a numeric id becomes "users_id") rather than a bare
    positional index. This matters because two different endpoints
    that each have exactly one id segment, e.g. /users/{id} and
    /invoices/{id}, must NOT collapse onto the same generic param name
    like "id0" -- if they did, a single identity's owned_object_ids
    entry for that name would get applied to both endpoints even
    though the identity's real user-id and invoice-id are different
    values, silently testing the wrong object on one of the two.
    Returns (templated_path, {param_name: original_value}).
    """
    segments = path.split("/")
    id_values: dict[str, str] = {}
    used_names: dict[str, int] = {}

    for i, seg in enumerate(segments):
        if not seg or not _looks_like_object_id(seg):
            continue

        # Prefer the nearest preceding non-id, non-empty segment as the
        # semantic prefix (e.g. "users" in /users/{id}/invoices/{id}).
        prefix = "id"
        for j in range(i - 1, -1, -1):
            candidate = segments[j]
            if candidate and not _looks_like_object_id(candidate):
                prefix = _sanitize_segment(candidate)
                break

        base_name = f"{prefix}_id"
        count = used_names.get(base_name, 0)
        param_name = base_name if count == 0 else f"{base_name}{count}"
        used_names[base_name] = count + 1

        id_values[param_name] = seg
        segments[i] = f"{{{param_name}}}"

    return "/".join(segments), id_values


def parse_burp_xml(path: str) -> list[CapturedRequest]:
    """
    Parses a Burp Suite 'Save items' XML export. Each <item> has a
    <url>, <method>, and a base64-encoded <request> (which we don't
    need beyond method/url for endpoint discovery).
    """
    tree = ET.parse(path)
    root = tree.getroot()
    captured: list[CapturedRequest] = []

    for item in root.findall("item"):
        url_elem = item.find("url")
        method_elem = item.find("method")
        if url_elem is None or url_elem.text is None:
            continue

        method = (method_elem.text if method_elem is not None else "GET") or "GET"
        parsed = urlsplit(url_elem.text)
        captured.append(CapturedRequest(method=method.upper(), url=parsed.path, raw_id_values={}))

    return captured


def parse_zap_json(path: str) -> list[CapturedRequest]:
    """
    Parses an OWASP ZAP JSON message export. ZAP's export format is a
    list of message objects, each with requestHeader containing the
    request line, e.g. "GET /api/orders/481 HTTP/1.1".
    """
    data = json.loads(Path(path).read_text())
    captured: list[CapturedRequest] = []

    messages = data if isinstance(data, list) else data.get("messages", [])

    for msg in messages:
        request_header = msg.get("requestHeader", "")
        first_line = request_header.split("\r\n")[0] if request_header else ""
        parts = first_line.split(" ")
        if len(parts) < 2:
            continue

        method, raw_path = parts[0], parts[1]
        parsed = urlsplit(raw_path)
        captured.append(CapturedRequest(method=method.upper(), url=parsed.path, raw_id_values={}))

    return captured


def captured_requests_to_endpoints(captured: list[CapturedRequest]) -> list[Endpoint]:
    """
    Deduplicates captured requests into unique (method, templated path)
    endpoint templates, mirroring what spec_parser.extract_endpoints
    produces from an OpenAPI spec so both flow into the same Scanner.
    """
    seen: dict[tuple[str, str], Endpoint] = {}

    for req in captured:
        templated_path, id_values = _templatize_path(req.url)
        key = (req.method, templated_path)
        if key in seen:
            continue

        seen[key] = Endpoint(
            method=req.method,
            path_template=templated_path,
            resolved_path=templated_path,
            object_id_params={name: "" for name in id_values},
            operation_id=None,
            is_state_changing=req.method in STATE_CHANGING_METHODS,
        )

    return list(seen.values())


def load_endpoints_from_traffic(path: str, source: str = "auto") -> list[Endpoint]:
    """
    source: "burp", "zap", or "auto" (guess from file content).
    """
    if source == "auto":
        text_start = Path(path).read_text(errors="ignore")[:200].lstrip()
        source = "burp" if text_start.startswith("<") else "zap"

    if source == "burp":
        captured = parse_burp_xml(path)
    elif source == "zap":
        captured = parse_zap_json(path)
    else:
        raise ValueError(f"Unknown traffic source: {source}")

    return captured_requests_to_endpoints(captured)
