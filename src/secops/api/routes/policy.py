from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from secops.audit.repository import record_event
from secops.db import get_db
from secops.policy.engine import evaluate_policy
from secops.policy.schemas import PolicyDecision, PolicyRequest

router = APIRouter(prefix="/v1/policy", tags=["policy"])


@router.post("/evaluate", response_model=PolicyDecision)
def evaluate(
    request: PolicyRequest,
    db: Annotated[Session, Depends(get_db)],
) -> PolicyDecision:
    decision = evaluate_policy(request)
    record_event(
        db,
        tenant_id=request.tenant_id,
        event_type="policy_decision",
        subject_id=request.incident_id,
        request=request.model_dump(mode="json", exclude={"approval_token"}),
        decision=decision.model_dump(mode="json"),
    )
    return decision
