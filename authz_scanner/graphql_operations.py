"""
GraphQL BOLA support.

Unlike REST, there is no reliable way to auto-derive "which query
returns someone else's private object" purely from an introspection
schema, since introspection only exposes types and field names, not
which arguments gate ownership. So this module takes an explicit,
small operations manifest the user writes once per target: each
operation names its id-like variables, and the scanner substitutes
different identities' owned object ids into those variables the same
way it substitutes path parameters for REST.

This keeps GraphQL testing honest: the tool doesn't pretend to
magically discover authorization logic it cannot see, but it still
automates the tedious part (replaying every operation under every
identity and diffing structurally), which is where GraphQL BOLA
testing tools are especially thin in the wild.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class GraphQLOperation:
    name: str
    query: str
    # Names of variables in `query` that represent object identifiers,
    # e.g. ["userId"] for `query($userId: ID!) { user(id: $userId) {...} }`
    id_variables: list[str]
    # Any non-id variables that should be held constant across identities,
    # e.g. pagination args.
    static_variables: dict[str, Any] = field(default_factory=dict)


def load_operations(path: str) -> list[GraphQLOperation]:
    raw = json.loads(Path(path).read_text())
    return [
        GraphQLOperation(
            name=item["name"],
            query=item["query"],
            id_variables=item.get("id_variables", []),
            static_variables=item.get("static_variables", {}),
        )
        for item in raw
    ]
