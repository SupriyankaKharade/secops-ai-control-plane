from secops.config import get_settings
from secops.policy.approvals import action_fingerprint, verify_approval_token
from secops.policy.schemas import ActionType, PolicyDecision, PolicyRequest
from secops.router.schemas import AssetCriticality


def evaluate_policy(request: PolicyRequest) -> PolicyDecision:
    fingerprint = action_fingerprint(request)

    if request.action_type == ActionType.READ_ENRICH:
        return PolicyDecision(
            decision="allow",
            allowed=True,
            requires_approval=False,
            reasons=["Read/enrich operations are permitted by the local baseline policy."],
            action_hash=fingerprint,
        )

    required_approvers = (
        2
        if request.asset_criticality in {AssetCriticality.HIGH, AssetCriticality.CROWN_JEWEL}
        else 1
    )
    if not request.approval_token:
        return PolicyDecision(
            decision="deny",
            allowed=False,
            requires_approval=True,
            reasons=[f"State-changing action requires {required_approvers} distinct approver(s)."],
            action_hash=fingerprint,
        )

    valid, reason = verify_approval_token(
        request.approval_token,
        request,
        secret=get_settings().approval_hmac_secret,
        required_approvers=required_approvers,
    )
    return PolicyDecision(
        decision="allow" if valid else "deny",
        allowed=valid,
        requires_approval=not valid,
        reasons=[reason],
        action_hash=fingerprint,
    )
