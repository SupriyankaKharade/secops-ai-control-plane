from secops.router.engine import route_alert
from secops.router.schemas import RouteRequest


def base_request(**overrides):
    values = {
        "tenant_id": "tenant-a",
        "incident_id": "inc-001",
        "severity": "medium",
        "xgb_probability": 0.10,
        "novelty_score": 0.05,
    }
    values.update(overrides)
    return RouteRequest(**values)


def test_low_risk_is_auto_close_candidate():
    result = route_alert(base_request())
    assert result.outcome == "auto_close_candidate"
    assert result.sampled_for_audit is True
    assert result.frontier_required is False


def test_crown_jewel_escalates():
    result = route_alert(base_request(asset_criticality="crown_jewel"))
    assert result.route == "frontier_review"
    assert result.frontier_required is True


def test_duplicate_stops_at_stage_zero():
    result = route_alert(base_request(duplicate=True))
    assert result.outcome == "deduplicated"
    assert result.route == "stage_0"


def test_high_uncertainty_escalates():
    result = route_alert(base_request(uncertainty=0.8))
    assert result.outcome == "escalated"
