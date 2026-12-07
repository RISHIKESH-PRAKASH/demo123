from fastapi import FastAPI, Depends
from sqlalchemy.orm import Session
from shield.db.database import SessionLocal, engine, Base
from shield.db.models import Alert
from pydantic import BaseModel, ConfigDict
from typing import List

Base.metadata.create_all(bind=engine)

app = FastAPI(title="S.H.I.E.L.D API")

def get_db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

class AlertResponse(BaseModel):
    id: str
    timestamp: str
    source_ip: str
    threat_category: str
    risk_score: int
    risk_level: str
    evidence: str

    model_config = ConfigDict(from_attributes=True)

@app.get("/health")
def health_check():
    return {"status": "healthy"}

@app.get("/alerts", response_model=List[AlertResponse])
def get_alerts(skip: int = 0, limit: int = 100, db: Session = Depends(get_db_session)):
    alerts = db.query(Alert).order_by(Alert.timestamp.desc()).offset(skip).limit(limit).all()
    for a in alerts:
        a.timestamp = str(a.timestamp)
    return alerts
