# Authorization Testing Report: OWASP crAPI

Generated: 2026-08-10 05:44 UTC
Total findings: 2

## Summary by Severity

- High: 2

## Findings

### 1. [High] Broken Object Level Authorization on GET /identity/api/v2/vehicle/eacf7040-ba8f-43b6-ada9-07572d7ebfef/location

- Attacking identity: `victim`
- Victim identity: `attacker`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: email

### 2. [High] Broken Object Level Authorization on GET /identity/api/v2/vehicle/437fa886-41ef-4564-9ea7-27b69b193119/location

- Attacking identity: `attacker`
- Victim identity: `victim`
- Baseline status: 200
- Test status: 200
- Evidence: Test identity received a 200 response sharing 100% of the owner's response structure
- Sensitive fields exposed: email
