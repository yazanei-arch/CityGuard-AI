from fastapi import FastAPI
from pydantic import BaseModel
from typing import List
from engine import evaluate_incident

app = FastAPI(title="CityGuard AI - Response & Recovery")

class IncidentRequest(BaseModel):
    incident_id: str
    severity: str
    affected_assets: List[str]
    attack_type: str = "Lateral Movement"

@app.get("/health")
def health_check():
    return {"status": "ok", "team": "Response & Recovery"}

@app.post("/api/response/evaluate")
def evaluate(incident: IncidentRequest):
    return evaluate_incident(incident.dict())

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8003)
