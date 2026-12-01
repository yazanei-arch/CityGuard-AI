from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from engine import evaluate_incident, execute_containment, execute_recovery, get_system_status

app = FastAPI(title="CityGuard AI - Team 3 Response & Recovery")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class IncidentRequest(BaseModel):
    incident_id: str
    timestamp: Optional[str] = None
    classification: Optional[str] = "suspected_cyber"
    severity: Optional[str] = "high"
    affected_assets: List[str] = []
    affected_services: Optional[List[str]] = []
    evidence: Optional[List[str]] = []
    suspected_origin: Optional[str] = None
    service_status: Optional[Dict[str, Any]] = {}

class ActionRequest(BaseModel):
    asset_ids: List[str]
    incident_id: Optional[str] = None

@app.get("/health")
def health_check():
    return {"status": "ok", "team": "Response & Recovery"}

@app.get("/api/response/status")
def status():
    return get_system_status()

@app.post("/api/response/evaluate")
def evaluate(incident: IncidentRequest):
    return evaluate_incident(incident.model_dump())

@app.post("/api/response/contain")
def contain(req: ActionRequest):
    return execute_containment(req.asset_ids, req.incident_id)

@app.post("/api/response/recover")
def recover(req: ActionRequest):
    return execute_recovery(req.asset_ids, req.incident_id)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8003)
