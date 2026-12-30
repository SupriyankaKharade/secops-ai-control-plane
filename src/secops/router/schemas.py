from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AssetCriticality(StrEnum):
    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"
    CROWN_JEWEL = "crown_jewel"


class RouteRequest(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    incident_id: str = Field(min_length=1, max_length=128)
    severity: Severity
    asset_criticality: AssetCriticality = AssetCriticality.NORMAL
    xgb_probability: float = Field(ge=0, le=1)
    novelty_score: float = Field(default=0, ge=0, le=1)
    model8b_probability: float | None = Field(default=None, ge=0, le=1)
    uncertainty: float = Field(default=0, ge=0, le=1)
    duplicate: bool = False
    tenant_entitled: bool = True
    maintenance_window: bool = False


class RouteDecision(BaseModel):
    route: str
    outcome: str
    reasons: list[str]
    frontier_required: bool
    sampled_for_audit: bool = False
