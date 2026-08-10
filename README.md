# authz-scanner

A multi-identity authorization testing framework for REST APIs. Detects Broken Object Level Authorization (BOLA), Broken Function Level Authorization (BFLA), and Mass Assignment, the top authorization-related categories in the OWASP API Security Top 10.

## Why this exists

Authorization testing is one of the most consistently under-tested areas of API security. Manual testers skip it because it is tedious to repeat across every endpoint and every role combination, and most existing tools (Burp extensions like Autorize) only do shallow status-code comparison, which produces both false positives and false negatives.

This project takes a structural approach instead: it replays every discovered endpoint under every provided identity, and instead of just checking whether a request returned 200 or 403, it diffs the actual response structure and field content against a known-good baseline to determine whether real, unauthorized data was returned.

## How it works

1. Parse an OpenAPI spec and extract every endpoint, flagging path parameters that look like object identifiers (`userId`, `invoiceId`, etc).
2. For each identity you provide (with credentials and the object IDs they legitimately own), replay each endpoint as the owner to establish a baseline response.
3. Replay the same resolved request as every other identity.
4. Structurally diff the two responses: status code, JSON key overlap, and sensitive-field presence, to decide whether unauthorized access actually occurred, not just whether the status code differed.
5. Classify each confirmed finding as BOLA, BFLA, or Mass Assignment, assign a severity, and generate a markdown report.

## Project structure

```
authz_scanner/
  models.py                Core data classes: Identity, Endpoint, ProbeResult, Finding
  spec_parser.py            OpenAPI spec parsing and object-id parameter detection
  traffic_import.py       Spec-free endpoint discovery from Burp Suite / ZAP exports
  replayer.py                 HTTP client that replays REST requests under a given identity
  differ.py                     Structural response comparison, the core detection logic (shared by REST and GraphQL)
  classifier.py               Turns diff verdicts into taxonomy-tagged, severity-rated findings
  scanner.py                   Orchestrates the full REST sweep across endpoints and identities
  graphql_operations.py  GraphQL operations manifest loader
  graphql_replayer.py      GraphQL request replayer, normalizes GraphQL error semantics
  graphql_scanner.py        Orchestrates the GraphQL BOLA sweep
  report.py                     Markdown and JSON report generation
  cli.py                            REST CLI entry point (OpenAPI spec or traffic-import)
  graphql_cli.py             GraphQL CLI entry point
tests/                            Unit tests for the parser, differ, traffic import, and GraphQL scanner
examples/                       Example identity configs, operations manifests, and vulnerable validation targets
docs/                              Validation run reports from live scans against known-vulnerable targets
```

## Usage

```bash
pip install -r requirements.txt

python -m authz_scanner.cli \
  --spec examples/crapi_openapi.json \
  --base-url http://localhost:8888 \
  --identities examples/identities.example.json \
  --out report.md
```

Identity config format:

```json
[
  {
    "name": "user_a",
    "role_rank": 1,
    "headers": { "Authorization": "Bearer <token>" },
    "owned_object_ids": { "userId": "1001" }
  }
]
```

## Status and roadmap

This is an active research project, not a finished product. Current state:

- BOLA sweep: implemented and tested (OpenAPI spec input and Burp/ZAP traffic import)
- BFLA sweep: implemented, needs broader real-world validation
- Mass assignment probe: implemented for single-endpoint targeted testing
- GraphQL BOLA sweep: implemented against an explicit operations manifest (see below), validated end to end against a live target
- Burp/ZAP traffic import: implemented, spec-free endpoint discovery from proxy history

### Traffic-import id-parameter naming

Endpoints discovered from traffic (rather than an OpenAPI spec) get id parameters named from the resource segment preceding them (e.g. `/users/{users_id}`, `/invoices/{invoices_id}`), not a bare positional index. This was previously a real bug: an earlier version used generic names like `id0` based on position alone, so two different single-id endpoints such as `/users/{id0}` and `/invoices/{id0}` would collide on the same identity's owned-id mapping, silently testing the wrong object on one of the two. Fixed and validated: see `docs/traffic_import_mixed_resources_validation_run_report.md`, which scans both `/users/` and `/invoices/` endpoints together via the same Burp export and confirms each resource type resolves to its own correct object id.

### GraphQL BOLA sweep

GraphQL introspection exposes types and field names but not which arguments gate ownership, so this cannot be fully auto-derived the way REST endpoints are from an OpenAPI spec. Instead, you provide a small operations manifest naming each query/mutation's id-like variables:

```json
[
  {
    "name": "getUser",
    "query": "query getUser($userId: ID!) { user(id: $userId) { id email } }",
    "id_variables": ["userId"]
  }
]
```

Run with:

```bash
python -m authz_scanner.graphql_cli \
  --endpoint http://localhost:8889/graphql \
  --operations examples/graphql_operations.json \
  --identities examples/graphql_identities.json \
  --out graphql_report.md
```

The GraphQL replayer normalizes GraphQL's "200 OK with an errors array" convention into the same status-code semantics the REST differ expects, so both REST and GraphQL findings go through identical detection logic and land in the same report format. Validated end to end against a live deliberately-vulnerable target; see `docs/graphql_validation_run_report.md`.

Not yet implemented: auto-derivation of testable operations from a GraphQL introspection schema (the manifest above must currently be written by hand per target).

Planned validation: running this against OWASP's deliberately vulnerable API targets (crAPI, vAPI) to produce a public research write-up with real, reproducible findings.

## Legal

Only run this against systems you own or have explicit written authorization to test. Unauthorized access to computer systems is illegal in most jurisdictions.

## License

MIT

## Validation run

Ran against a small deliberately-vulnerable target (`examples/vulnerable_target.py`) reproducing three real crAPI-style flaws: BOLA on profile and invoice reads, BFLA on user deletion, and mass assignment on invoice updates. The scanner correctly detected all six planted vulnerabilities with correct classification and severity, with zero false positives on the endpoints tested correctly. Full output in `docs/validation_run_report.md`.

Next: run against OWASP crAPI itself (via Docker) for a public research write-up with a real, widely-recognized target.
