from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from secops.audit.repository import record_event
from secops.db import get_db
from secops.router.engine import route_alert
from secops.router.schemas import RouteDecision, RouteRequest

router = APIRouter(prefix="/v1", tags=["routing"])


@router.post("/route", response_model=RouteDecision)
def route(
    request: RouteRequest,
    db: Annotated[Session, Depends(get_db)],
) -> RouteDecision:
    decision = route_alert(request)
    record_event(
        db,
        tenant_id=request.tenant_id,
        event_type="routing_decision",
        subject_id=request.incident_id,
        request=request.model_dump(mode="json"),
        decision=decision.model_dump(mode="json"),
    )
    return decision
