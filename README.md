# SecOps AI Control Plane

A local-first reference implementation of a governed security-operations control plane.
The first milestone implements **deterministic tiered alert routing**, **policy evaluation**,
**scoped HMAC approval tokens**, and **PostgreSQL-backed audit events**.

> This is a development scaffold, not a production security product. It does not connect to
> real EDR/IAM systems and does not execute remediation actions.

## V1 architecture

```mermaid
flowchart LR
    A[Alert API] --> B[Stage 0 deterministic gates]
    B --> C[Stage 1 risk score]
    C --> D{Escalation required?}
    D -->|Yes| E[Frontier review proposal]
    D -->|No, uncertain| F[Secondary model queue]
    D -->|Low risk| G[Audit-sampled close candidate]
    H[Policy API] --> I[Deterministic policy engine]
    I --> J{Read or write?}
    J -->|Read/enrich| K[Allow]
    J -->|State change| L[Verify scoped approval]
    L --> M[Allow or deny]
    B --> N[(PostgreSQL audit log)]
    I --> N
```

### Deliberate V1 choices

- Python 3.12 + FastAPI + Pydantic v2.
- PostgreSQL is the Docker-backed durable store.
- Routing and policy evaluation are deterministic and independently unit-testable.
- HMAC approval tokens bind tenant, incident, exact action and expiry.
- High/crown-jewel assets require two distinct approvers in the demo policy.
- No model API keys, cloud accounts, Kafka, Temporal or vendor connectors are needed.

The router returns a **proposal/routing decision only**. The policy endpoint evaluates authorization only.
There is no endpoint that executes a host isolation, token revocation or network block.

## Prerequisites

- Docker Desktop (or Docker Engine) with Docker Compose v2.
- Python 3.12+ if you also want to run tests outside Docker.
- VS Code recommended extensions: Python, Pylance, Docker.

## 1. Create your local environment

```bash
cp .env.example .env
```

Edit `.env` and replace `APPROVAL_HMAC_SECRET` with a long random local value.
Do not commit `.env`.

## 2. Start the Docker environment

```bash
docker compose up --build
```

Wait until `secops-postgres` is healthy and `secops-api` is listening.

- API: http://localhost:8000
- Swagger UI: http://localhost:8000/docs
- Health: http://localhost:8000/health

Stop containers:

```bash
docker compose down
```

Stop and delete the local database volume (destructive):

```bash
docker compose down -v
```

## 3. Try alert routing

```bash
curl -X POST http://localhost:8000/v1/route \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "tenant-a",
    "incident_id": "inc-001",
    "severity": "medium",
    "asset_criticality": "normal",
    "xgb_probability": 0.12,
    "novelty_score": 0.08
  }'
```

Expected outcome: `auto_close_candidate`, with audit sampling enabled.

Try a crown-jewel alert by changing `asset_criticality` to `crown_jewel`.
It should route to `frontier_review`.

## 4. Try policy evaluation

A read/enrich request should be allowed:

```bash
curl -X POST http://localhost:8000/v1/policy/evaluate \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "tenant-a",
    "incident_id": "inc-001",
    "action_type": "read_enrich",
    "target_entity": "host-123"
  }'
```

A write request without approval must be denied:

```bash
curl -X POST http://localhost:8000/v1/policy/evaluate \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "tenant-a",
    "incident_id": "inc-001",
    "action_type": "isolate_host",
    "target_entity": "host-123",
    "asset_criticality": "normal"
  }'
```

### Generate a local demo approval

In a second terminal, create a virtual environment and install the package (or use your existing project venv):

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python scripts/create_demo_approval.py \
  --tenant tenant-a \
  --incident inc-001 \
  --action isolate_host \
  --target host-123 \
  --approver analyst-1
```

Copy the printed token into the `approval_token` field of the policy request.
For `high` or `crown_jewel` assets, supply two different `--approver` arguments.

This helper is only for local demonstration. A real system must issue approvals through an
authenticated approval service with RBAC, separation of duties, immutable identity records,
and signed approval evidence.

## 5. Run tests locally

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check src tests
```

The initial tests cover routing thresholds, stage-0 gates, approval requirements, and action binding.

## API summary

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness |
| POST | `/v1/route` | Deterministic alert routing |
| POST | `/v1/policy/evaluate` | Evaluate read/write authorization |

## Security boundaries and known limitations

1. **No authentication yet.** `tenant_id` is request data, not a verified identity claim. Never expose
   this service to an untrusted network.
2. **No remediation execution.** A policy allow is not an instruction to execute a vendor action.
3. **Demo HMAC approvals.** The local helper is not a replacement for a production approval workflow.
4. **No migrations yet.** SQLAlchemy creates the initial table at startup; Alembic should be added
   before evolving shared environments.
5. **No rate limits, tenant quotas or cell isolation yet.**
6. **No real ML inference.** Probability inputs are supplied by the caller to exercise routing logic.
7. **Audit is append-oriented at application level, not WORM storage.** Production needs immutable
   storage, retention controls and tamper-evident integrity checks.

## Suggested next milestones

1. Add authentication and derive tenant scope from verified claims.
2. Add Alembic migrations and audit integrity chaining.
3. Add a durable workflow abstraction and stateful mock EDR/IAM connectors.
4. Add per-tenant budgets, rate limits, circuit breakers and queue isolation.
5. Add model adapters, calibration/evaluation datasets and replay tests.
6. Add OPA/Cedar as a separately deployable policy backend.
7. Add OpenTelemetry traces and metrics.
8. Add CI, dependency scanning, secret scanning and container scanning.

## GitHub checklist

Before pushing:
- [ ] Replace the local HMAC secret in `.env`.
- [ ] Confirm `.env` is not staged (`git status --short`).
- [ ] Run `pytest` and `ruff check src tests`.
- [ ] Start the Docker stack and test `/health`, `/v1/route`, and `/v1/policy/evaluate`.
- [ ] Review the security limitations above.
