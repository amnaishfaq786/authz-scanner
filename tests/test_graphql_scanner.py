from authz_scanner.graphql_operations import GraphQLOperation
from authz_scanner.graphql_scanner import GraphQLScanner
from authz_scanner.models import Endpoint, Identity, ProbeResult

OPERATION = GraphQLOperation(
    name="getUser",
    query="query getUser($userId: ID!) { user(id: $userId) { id email } }",
    id_variables=["userId"],
)

USER_A = Identity(name="user_a", role_rank=1, owned_object_ids={"userId": "1001"})
USER_B = Identity(name="user_b", role_rank=1, owned_object_ids={"userId": "1002"})

DATA = {
    "1001": {"id": "1001", "email": "alice@example.com"},
    "1002": {"id": "1002", "email": "bob@example.com"},
}


class StubGraphQLReplayer:
    """Simulates a GraphQL endpoint without any real network I/O."""

    def __init__(self, deny_cross_identity: bool):
        self.deny_cross_identity = deny_cross_identity

    def probe(self, operation, identity, variables):
        requested_id = variables["userId"]
        owns_it = identity.owned_object_ids.get("userId") == requested_id

        pseudo_endpoint = Endpoint(
            method="POST", path_template="/graphql",
            resolved_path=f"/graphql#{operation.name}",
            object_id_params={"userId": requested_id},
            operation_id=operation.name,
        )

        if not owns_it and self.deny_cross_identity:
            return ProbeResult(
                endpoint=pseudo_endpoint, identity=identity,
                status_code=403, response_body=None, response_headers={}, elapsed_ms=1.0,
            )

        return ProbeResult(
            endpoint=pseudo_endpoint, identity=identity,
            status_code=200, response_body=DATA[requested_id], response_headers={}, elapsed_ms=1.0,
        )


def test_graphql_bola_detected_when_cross_identity_allowed():
    replayer = StubGraphQLReplayer(deny_cross_identity=False)
    scanner = GraphQLScanner(replayer, [USER_A, USER_B])
    findings = scanner.run_bola_sweep([OPERATION])
    assert len(findings) == 2  # user_a can read user_b's data and vice versa
    attackers = {f.attacking_identity for f in findings}
    assert attackers == {"user_a", "user_b"}


def test_graphql_bola_not_flagged_when_properly_denied():
    replayer = StubGraphQLReplayer(deny_cross_identity=True)
    scanner = GraphQLScanner(replayer, [USER_A, USER_B])
    findings = scanner.run_bola_sweep([OPERATION])
    assert findings == []


def test_graphql_operation_without_id_variables_is_skipped():
    no_id_op = GraphQLOperation(name="ping", query="query { ping }", id_variables=[])
    replayer = StubGraphQLReplayer(deny_cross_identity=False)
    scanner = GraphQLScanner(replayer, [USER_A, USER_B])
    findings = scanner.run_bola_sweep([no_id_op])
    assert findings == []
