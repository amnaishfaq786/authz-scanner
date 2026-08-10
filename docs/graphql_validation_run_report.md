# Authorization Testing Report: GraphQL Vulnerable Target (local validation run)

Generated: 2026-08-06 03:41 UTC
Total findings: 4

## Summary by Severity

- High: 2
- Medium: 2

## Findings

### 1. [High] Broken Object Level Authorization on POST /graphql#getUser

- Attacking identity: `user_b`
- Victim identity: `user_a`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: user.email, user.ssn

### 2. [High] Broken Object Level Authorization on POST /graphql#getUser

- Attacking identity: `user_a`
- Victim identity: `user_b`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: user.email, user.ssn

### 3. [Medium] Broken Object Level Authorization on POST /graphql#getInvoice

- Attacking identity: `user_b`
- Victim identity: `user_a`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure

### 4. [Medium] Broken Object Level Authorization on POST /graphql#getInvoice

- Attacking identity: `user_a`
- Victim identity: `user_b`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
