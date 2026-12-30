from secops.router.rules import (
    HIGH_RISK_THRESHOLD,
    LOW_RISK_THRESHOLD,
    MODEL_DISAGREEMENT_THRESHOLD,
    NOVELTY_ESCALATION_THRESHOLD,
    UNCERTAINTY_ESCALATION_THRESHOLD,
)
from secops.router.schemas import AssetCriticality, RouteDecision, RouteRequest, Severity


def route_alert(request: RouteRequest) -> RouteDecision:
    """Deterministic, explainable routing. It never invokes a model or takes an action."""
    if not request.tenant_entitled:
        return RouteDecision(
            route="stage_0",
            outcome="rejected",
            reasons=["Tenant is not entitled to this processing path."],
            frontier_required=False,
        )

    if request.duplicate:
        return RouteDecision(
            route="stage_0",
            outcome="deduplicated",
            reasons=["Duplicate event suppressed before model routing."],
            frontier_required=False,
        )

    if request.maintenance_window and request.severity in {Severity.LOW, Severity.MEDIUM}:
        return RouteDecision(
            route="stage_0",
            outcome="maintenance_suppressed",
            reasons=["Low/medium severity event overlaps an approved maintenance window."],
            frontier_required=False,
            sampled_for_audit=True,
        )

    reasons: list[str] = []
    if request.severity in {Severity.HIGH, Severity.CRITICAL}:
        reasons.append(f"{request.severity.value} severity.")
    if request.asset_criticality == AssetCriticality.CROWN_JEWEL:
        reasons.append("Crown-jewel asset.")
    if request.novelty_score >= NOVELTY_ESCALATION_THRESHOLD:
        reasons.append("High novelty score.")
    if request.uncertainty >= UNCERTAINTY_ESCALATION_THRESHOLD:
        reasons.append("High model uncertainty.")
    if request.model8b_probability is not None:
        disagreement = abs(request.xgb_probability - request.model8b_probability)
        if disagreement > MODEL_DISAGREEMENT_THRESHOLD:
            reasons.append(f"Model disagreement ({disagreement:.2f}) exceeds threshold.")

    if reasons:
        return RouteDecision(
            route="frontier_review",
            outcome="escalated",
            reasons=reasons,
            frontier_required=True,
        )

    if request.xgb_probability < LOW_RISK_THRESHOLD and request.novelty_score < 0.20:
        return RouteDecision(
            route="stage_1_xgb",
            outcome="auto_close_candidate",
            reasons=["Low calibrated risk and low novelty; retain audit sampling."],
            frontier_required=False,
            sampled_for_audit=True,
        )

    if request.model8b_probability is None:
        return RouteDecision(
            route="stage_2_small_model",
            outcome="needs_secondary_analysis",
            reasons=["Candidate requires a secondary model assessment."],
            frontier_required=False,
        )

    if request.xgb_probability >= HIGH_RISK_THRESHOLD:
        return RouteDecision(
            route="frontier_review",
            outcome="escalated",
            reasons=["High risk probability."],
            frontier_required=True,
        )

    return RouteDecision(
        route="stage_2_small_model",
        outcome="analyst_review",
        reasons=["Risk is not low enough for auto-close and no escalation trigger fired."],
        frontier_required=False,
    )
