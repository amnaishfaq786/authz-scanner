# Authorization Testing Report: Vulnerable Target via Burp import (mixed resources)

Generated: 2026-08-06 08:35 UTC
Total findings: 4

## Summary by Severity

- High: 4

## Findings

### 1. [High] Broken Object Level Authorization on GET /users/1001/profile

- Attacking identity: `user_b`
- Victim identity: `user_a`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: email, phone

### 2. [High] Broken Object Level Authorization on GET /users/1002/profile

- Attacking identity: `user_a`
- Victim identity: `user_b`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: email, phone

### 3. [High] Broken Object Level Authorization on GET /invoices/5001

- Attacking identity: `user_b`
- Victim identity: `user_a`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: card_number

### 4. [High] Broken Object Level Authorization on GET /invoices/5002

- Attacking identity: `user_a`
- Victim identity: `user_b`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: card_number
