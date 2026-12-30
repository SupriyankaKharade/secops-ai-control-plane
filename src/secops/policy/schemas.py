from enum import StrEnum

from pydantic import BaseModel, Field

from secops.router.schemas import AssetCriticality


class ActionType(StrEnum):
    READ_ENRICH = "read_enrich"
    ISOLATE_HOST = "isolate_host"
    REVOKE_TOKEN = "revoke_token"
    BLOCK_CIDR = "block_cidr"


class PolicyRequest(BaseModel):
    tenant_id: str = Field(min_length=1, max_length=128)
    incident_id: str = Field(min_length=1, max_length=128)
    action_type: ActionType
    target_entity: str = Field(min_length=1, max_length=256)
    asset_criticality: AssetCriticality = AssetCriticality.NORMAL
    approval_token: str | None = None


class PolicyDecision(BaseModel):
    decision: str
    allowed: bool
    requires_approval: bool
    reasons: list[str]
    action_hash: str
