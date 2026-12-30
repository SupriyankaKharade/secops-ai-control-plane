# Architecture Notes — V1

## Routing contract

`route_alert()` is a pure function: the same validated input yields the same decision.
It performs no network calls and has no side effects.

Priority order:
1. Reject ineligible tenant.
2. Suppress duplicate.
3. Suppress low/medium severity events in a maintenance window (audit sampled).
4. Escalate on high/critical severity, crown-jewel asset, novelty, uncertainty or model disagreement.
5. Mark sufficiently low-risk alerts as auto-close candidates (audit sampled).
6. Route unresolved cases to the secondary-model path or analyst review.

Thresholds live in `router/rules.py` and should become versioned configuration before production.

## Policy contract

`evaluate_policy()` is a pure authorization decision apart from reading the configured signing secret.
Read/enrich is allowed by the local baseline. Every state-changing action requires a signed token.
The token is bound to tenant, incident, action type, target, criticality and expiry.
High/crown-jewel targets require two distinct approver identifiers.

This is not yet a complete identity system: approver strings are not authenticated identities.
The production design must verify signatures from a trusted approval service and enforce RBAC/ABAC
outside the LLM and outside the tool adapter.

## Audit contract

API handlers persist request/decision pairs in PostgreSQL. Approval tokens are intentionally
excluded from the stored request body. Production audit should additionally record identity claims,
policy version, code/model versions, trace IDs, and a tamper-evident chain or WORM destination.
