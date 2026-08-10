"""
A small deliberately-vulnerable REST API used to validate authz-scanner
end to end. It intentionally reproduces three real vulnerability
patterns commonly found in the wild and in crAPI:

1. BOLA on GET /users/<id>/profile and GET /invoices/<id>
   - Any authenticated user can fetch any other user's profile/invoice
     by changing the id, because the handler never checks that the
     requester owns the resource.

2. BFLA on DELETE /users/<id>
   - Intended to be admin-only, but the handler never checks the
     caller's role, so a regular user token can delete other users.

3. Mass assignment on PUT /invoices/<id>
   - The handler blindly applies whatever fields are sent in the body,
     so a regular user can flip is_paid to true or change amount_due.

Identity is simulated via a simple X-User header instead of real JWTs,
to keep the target dependency-free.
"""

from __future__ import annotations

from flask import Flask, jsonify, request

app = Flask(__name__)

USERS = {
    "1001": {"id": "1001", "owner": "user_a", "email": "alice@example.com",
              "phone": "555-0101", "role": "user"},
    "1002": {"id": "1002", "owner": "user_b", "email": "bob@example.com",
              "phone": "555-0102", "role": "user"},
    "1003": {"id": "1003", "owner": "user_c", "email": "carol@example.com",
              "phone": "555-0103", "role": "user"},
}

INVOICES = {
    "5001": {"id": "5001", "owner": "user_a", "amount_due": 250.00,
              "is_paid": False, "card_number": "4111-xxxx-xxxx-1111"},
    "5002": {"id": "5002", "owner": "user_b", "amount_due": 900.00,
              "is_paid": False, "card_number": "4111-xxxx-xxxx-2222"},
}


def current_user() -> str:
    return request.headers.get("X-User", "")


@app.get("/users/<user_id>/profile")
def get_profile(user_id: str):
    # VULNERABLE: no check that current_user() == USERS[user_id]["owner"]
    user = USERS.get(user_id)
    if user is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(user), 200


@app.get("/invoices/<invoice_id>")
def get_invoice(invoice_id: str):
    # VULNERABLE: same missing ownership check
    invoice = INVOICES.get(invoice_id)
    if invoice is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(invoice), 200


@app.put("/invoices/<invoice_id>")
def update_invoice(invoice_id: str):
    invoice = INVOICES.get(invoice_id)
    if invoice is None:
        return jsonify({"error": "not found"}), 404
    if invoice["owner"] != current_user():
        return jsonify({"error": "forbidden"}), 403

    # VULNERABLE: blindly applies every field in the body, including
    # ones that should never be client-settable (is_paid, amount_due).
    body = request.get_json(silent=True) or {}
    invoice.update(body)
    return jsonify(invoice), 200


@app.delete("/users/<user_id>")
def delete_user(user_id: str):
    # VULNERABLE: intended admin-only, but no role check at all.
    if user_id not in USERS:
        return jsonify({"error": "not found"}), 404
    del USERS[user_id]
    return jsonify({"deleted": user_id}), 200


@app.get("/health")
def health():
    return jsonify({"status": "ok"}), 200


@app.post("/reset")
def reset():
    # Test-only helper so repeated scanner runs against this in-memory
    # target start from a known state. Not part of the vulnerable
    # surface being scanned.
    USERS.clear()
    USERS.update({
        "1001": {"id": "1001", "owner": "user_a", "email": "alice@example.com",
                  "phone": "555-0101", "role": "user"},
        "1002": {"id": "1002", "owner": "user_b", "email": "bob@example.com",
                  "phone": "555-0102", "role": "user"},
        "1003": {"id": "1003", "owner": "user_c", "email": "carol@example.com",
                  "phone": "555-0103", "role": "user"},
    })
    INVOICES.clear()
    INVOICES.update({
        "5001": {"id": "5001", "owner": "user_a", "amount_due": 250.00,
                  "is_paid": False, "card_number": "4111-xxxx-xxxx-1111"},
        "5002": {"id": "5002", "owner": "user_b", "amount_due": 900.00,
                  "is_paid": False, "card_number": "4111-xxxx-xxxx-2222"},
    })
    return jsonify({"reset": True}), 200


if __name__ == "__main__":
    app.run(port=8888)
