from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from models import IncidentInput, OperatorActionInput
from engine import ResponseRecoveryEngine

app = FastAPI(title="CityGuard AI - Team 3: Response & Recovery Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

engine = ResponseRecoveryEngine()

@app.get("/health")
def health():
    return {"status": "ok", "module": "response_and_recovery"}

@app.get("/api/response/status")
def get_status():
    return engine.get_status()

@app.post("/api/response/evaluate")
def evaluate_incident(incident: IncidentInput):
    return engine.evaluate_incident(incident.model_dump())

@app.post("/api/response/contain")
def contain_incident(action: OperatorActionInput):
    return engine.approve_and_contain(action.incident_id, action.asset_ids, action.approved_by)

@app.post("/api/response/recover")
def recover_incident(action: OperatorActionInput):
    return engine.recover_and_close(action.incident_id, action.asset_ids, action.approved_by)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8003)
