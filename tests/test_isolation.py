import pytest
import os
from shield.db.models import Company, User, Alert, Base
from shield.db.database import engine, SessionLocal
from shield.core.ingestion import ingest_file
import tempfile

@pytest.fixture
def db_session():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    yield db
    db.close()
    Base.metadata.drop_all(bind=engine)

def test_company_isolation(db_session):
    c1 = Company(name="CompA")
    c2 = Company(name="CompB")
    db_session.add_all([c1, c2])
    db_session.commit()
    db_session.refresh(c1)
    db_session.refresh(c2)
    
    a1 = Alert(source_ip="1.1.1.1", threat_category="Malware", risk_score=90, risk_level="Malicious", evidence="x", raw_telemetry="y", company_id=c1.id)
    a2 = Alert(source_ip="2.2.2.2", threat_category="Phishing", risk_score=80, risk_level="Malicious", evidence="x", raw_telemetry="y", company_id=c2.id)
    db_session.add_all([a1, a2])
    db_session.commit()
    
    # query for c1
    c1_alerts = db_session.query(Alert).filter(Alert.company_id == c1.id).all()
    assert len(c1_alerts) == 1
    assert c1_alerts[0].source_ip == "1.1.1.1"

def test_malformed_records():
    # Test that the ingestion generator handles malformed JSON correctly
    content = '{"valid": false}\nnot_json\n{"timestamp":"2023-01-01T12:00:00"}\n'
    with tempfile.NamedTemporaryFile(delete=False, mode="w", suffix=".jsonl") as tmp:
        tmp.write(content)
        tmp_path = tmp.name
        
    iterator = ingest_file(tmp_path)
    results = list(iterator)
    
    os.remove(tmp_path)
    
    assert len(results) == 3
    assert results[0][1] == "rejected_validation_error"
    assert results[1][1] == "rejected_json_error"
    assert results[2][1] == "rejected_validation_error"

def test_empty_state_behavior(db_session):
    c1 = Company(name="EmptyComp")
    db_session.add(c1)
    db_session.commit()
    db_session.refresh(c1)
    
    alerts = db_session.query(Alert).filter(Alert.company_id == c1.id).all()
    assert len(alerts) == 0
