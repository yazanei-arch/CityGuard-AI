from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any

class IncidentInput(BaseModel):
    incident_id: str
    timestamp: Optional[str] = None
    classification: Optional[str] = "suspected_cyber"
    severity: Optional[str] = "high"
    affected_assets: List[str] = Field(default_factory=list)
    affected_services: List[str] = Field(default_factory=list)
    evidence: List[str] = Field(default_factory=list)
    suspected_origin: Optional[str] = None
    service_status: Dict[str, Any] = Field(default_factory=dict)

class OperatorActionInput(BaseModel):
    incident_id: str
    asset_ids: List[str]
    approved_by: str = "SOC_OPERATOR"
