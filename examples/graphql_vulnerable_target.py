"""
A minimal deliberately-vulnerable GraphQL-style endpoint used to
validate the GraphQL BOLA sweep end to end. It does not use a real
GraphQL library (to stay dependency-free); it recognizes the two
specific operations declared in examples/graphql_operations.json by
name and executes them against an in-memory dataset, exactly as a
real GraphQL server executing those resolvers would. The
vulnerability -- missing ownership check on the `user` and `invoice`
resolvers -- is the same shape as the REST vulnerable_target.py.
"""

from __future__ import annotations

from flask import Flask, jsonify, request

app = Flask(__name__)

USERS = {
    "1001": {"id": "1001", "owner": "user_a", "email": "alice@example.com", "ssn": "111-11-1111"},
    "1002": {"id": "1002", "owner": "user_b", "email": "bob@example.com", "ssn": "222-22-2222"},
}

INVOICES = {
    "5001": {"id": "5001", "owner": "user_a", "amount": 250.0, "cardLast4": "1111"},
    "5002": {"id": "5002", "owner": "user_b", "amount": 900.0, "cardLast4": "2222"},
}


def current_user() -> str:
    return request.headers.get("X-User", "")


@app.post("/graphql")
def graphql():
    body = request.get_json(silent=True) or {}
    query = body.get("query", "")
    variables = body.get("variables", {})

    # VULNERABLE: resolver never checks that current_user() owns the
    # requested id, identical in shape to the REST profile endpoint.
    if "getUser" in query or ("user(" in query and "email" in query):
        user = USERS.get(str(variables.get("userId")))
        if user is None:
            return jsonify({"errors": [{"message": "not found"}]}), 200
        return jsonify({"data": {"user": user}}), 200

    if "getInvoice" in query or ("invoice(" in query and "cardLast4" in query):
        invoice = INVOICES.get(str(variables.get("invoiceId")))
        if invoice is None:
            return jsonify({"errors": [{"message": "not found"}]}), 200
        return jsonify({"data": {"invoice": invoice}}), 200

    return jsonify({"errors": [{"message": "unknown operation"}]}), 200


@app.get("/health")
def health():
    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    app.run(port=8889)
