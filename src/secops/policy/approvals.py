import base64
import hashlib
import hmac
import json
import time
from typing import Any

from secops.policy.schemas import PolicyRequest


def action_fingerprint(request: PolicyRequest) -> str:
    canonical = {
        "tenant_id": request.tenant_id,
        "incident_id": request.incident_id,
        "action_type": request.action_type.value,
        "target_entity": request.target_entity,
        "asset_criticality": request.asset_criticality.value,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def issue_approval_token(
    request: PolicyRequest,
    *,
    secret: str,
    approvers: list[str],
    ttl_seconds: int = 900,
    now: int | None = None,
) -> str:
    """Local demo helper. In production, approval issuance belongs behind authenticated RBAC."""
    payload = {
        "tenant_id": request.tenant_id,
        "incident_id": request.incident_id,
        "action_hash": action_fingerprint(request),
        "approvers": sorted(set(approvers)),
        "expires_at": (now if now is not None else int(time.time())) + ttl_seconds,
    }
    body = (
        base64.urlsafe_b64encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        )
        .decode()
        .rstrip("=")
    )
    signature = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{signature}"


def verify_approval_token(
    token: str,
    request: PolicyRequest,
    *,
    secret: str,
    required_approvers: int,
    now: int | None = None,
) -> tuple[bool, str]:
    try:
        body, supplied_signature = token.split(".", 1)
        expected_signature = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(supplied_signature, expected_signature):
            return False, "Approval token signature is invalid."
        padded = body + "=" * (-len(body) % 4)
        payload: dict[str, Any] = json.loads(base64.urlsafe_b64decode(padded.encode()))
        current_time = now if now is not None else int(time.time())
        if int(payload["expires_at"]) < current_time:
            return False, "Approval token has expired."
        if payload["tenant_id"] != request.tenant_id:
            return False, "Approval token tenant does not match."
        if payload["incident_id"] != request.incident_id:
            return False, "Approval token incident does not match."
        if payload["action_hash"] != action_fingerprint(request):
            return False, "Approval token is not bound to this exact action."
        approvers = set(payload.get("approvers", []))
        if len(approvers) < required_approvers:
            return False, f"Action requires {required_approvers} distinct approver(s)."
        return True, "Valid scoped approval."
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return False, "Approval token is malformed."
