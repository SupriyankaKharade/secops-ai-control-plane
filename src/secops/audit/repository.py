import json
from typing import Any

from sqlalchemy.orm import Session

from secops.audit.models import AuditEvent


def record_event(
    db: Session,
    *,
    tenant_id: str,
    event_type: str,
    subject_id: str,
    request: dict[str, Any],
    decision: dict[str, Any],
) -> AuditEvent:
    event = AuditEvent(
        tenant_id=tenant_id,
        event_type=event_type,
        subject_id=subject_id,
        request_json=json.dumps(request, sort_keys=True, default=str),
        decision_json=json.dumps(decision, sort_keys=True, default=str),
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event
