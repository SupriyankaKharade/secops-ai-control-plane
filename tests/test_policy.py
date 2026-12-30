from secops.policy.approvals import issue_approval_token
from secops.policy.engine import evaluate_policy
from secops.policy.schemas import PolicyRequest


def test_read_enrich_is_allowed_without_approval():
    request = PolicyRequest(
        tenant_id="tenant-a",
        incident_id="inc-1",
        action_type="read_enrich",
        target_entity="host-1",
    )
    result = evaluate_policy(request)
    assert result.allowed is True
    assert result.requires_approval is False


def test_write_action_is_denied_without_approval():
    request = PolicyRequest(
        tenant_id="tenant-a",
        incident_id="inc-1",
        action_type="isolate_host",
        target_entity="host-1",
    )
    result = evaluate_policy(request)
    assert result.allowed is False
    assert result.requires_approval is True


def test_approval_token_is_bound_to_action(monkeypatch):
    monkeypatch.setenv("APPROVAL_HMAC_SECRET", "test-secret")
    from secops.config import get_settings

    get_settings.cache_clear()

    request = PolicyRequest(
        tenant_id="tenant-a",
        incident_id="inc-1",
        action_type="isolate_host",
        target_entity="host-1",
        asset_criticality="normal",
    )
    token = issue_approval_token(request, secret="test-secret", approvers=["analyst-1"])
    approved = request.model_copy(update={"approval_token": token})
    result = evaluate_policy(approved)
    assert result.allowed is True

    changed = approved.model_copy(update={"target_entity": "host-2"})
    assert evaluate_policy(changed).allowed is False
    get_settings.cache_clear()


def test_crown_jewel_requires_two_distinct_approvers(monkeypatch):
    monkeypatch.setenv("APPROVAL_HMAC_SECRET", "test-secret")
    from secops.config import get_settings

    get_settings.cache_clear()

    request = PolicyRequest(
        tenant_id="tenant-a",
        incident_id="inc-2",
        action_type="revoke_token",
        target_entity="token-1",
        asset_criticality="crown_jewel",
    )
    token = issue_approval_token(request, secret="test-secret", approvers=["analyst-1"])
    result = evaluate_policy(request.model_copy(update={"approval_token": token}))
    assert result.allowed is False
    get_settings.cache_clear()
