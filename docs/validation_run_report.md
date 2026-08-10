# Authorization Testing Report: Vulnerable Target (local validation run)

Generated: 2026-08-06 03:37 UTC
Total findings: 6

## Summary by Severity

- Critical: 2
- High: 4

## Findings

### 1. [Critical] Broken Function Level Authorization on DELETE /users/1003

- Attacking identity: `user_b`
- Baseline status: 404
- Test status: 200
- Evidence: Non-privileged identity 'user_b' received 200 on an operation expected to require 'user_a'

### 2. [Critical] Mass Assignment on PUT /invoices/5001

- Attacking identity: `user_a`
- Baseline status: 200
- Test status: 200
- Evidence: Server accepted unexpected privileged fields: is_paid, amount_due
- Sensitive fields exposed: is_paid, amount_due

### 3. [High] Broken Object Level Authorization on GET /users/1001/profile

- Attacking identity: `user_b`
- Victim identity: `user_a`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: email, phone

### 4. [High] Broken Object Level Authorization on GET /users/1002/profile

- Attacking identity: `user_a`
- Victim identity: `user_b`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: email, phone

### 5. [High] Broken Object Level Authorization on GET /invoices/5001

- Attacking identity: `user_b`
- Victim identity: `user_a`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: card_number

### 6. [High] Broken Object Level Authorization on GET /invoices/5002

- Attacking identity: `user_a`
- Victim identity: `user_b`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: card_number
