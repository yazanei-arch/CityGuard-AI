from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List
from engine import evaluate_incident, execute_containment, execute_recovery, get_system_status

app = FastAPI(title="CityGuard AI - Response & Recovery")

# אפשור גישה מהדשבורד של צוות 4 (CORS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class IncidentRequest(BaseModel):
    incident_id: str
    severity: str
    affected_assets: List[str]
    attack_type: str = "Lateral Movement"

class ActionRequest(BaseModel):
    asset_ids: List[str]

@app.get("/health")
def health_check():
    return {"status": "ok", "team": "Response & Recovery"}

@app.get("/api/response/status")
def status():
    return get_system_status()

@app.post("/api/response/evaluate")
def evaluate(incident: IncidentRequest):
    return evaluate_incident(incident.dict())

@app.post("/api/response/contain")
def contain(req: ActionRequest):
    return execute_containment(req.asset_ids)

@app.post("/api/response/recover")
def recover(req: ActionRequest):
    return execute_recovery(req.asset_ids)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8003)
