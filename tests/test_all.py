import pytest
import os
import tempfile
from datetime import datetime, timedelta
from fastapi.testclient import TestClient

from shield.data.schema import TelemetryEvent
from shield.core.ingestion import parse_line, ingest_file
from shield.core.features import FeatureStore, FEATURE_NAMES
from shield.core.risk import compute_risk_score, calculate_heuristic_penalty, map_risk_level
from shield.core.explainability import generate_evidence
from shield.api.main import app
from shield.db.database import Base, engine, SessionLocal
from shield.db.models import Alert
from pydantic import ValidationError

@pytest.fixture(autouse=True)
def setup_database():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)

def test_schema_validation_valid():
    event, status = parse_line('{"timestamp":"2023-01-01T12:00:00","source_ip":"1.2.3.4","dest_ip":"5.6.7.8","dest_port":80,"protocol":"TCP","bytes_transferred":100,"packets":1,"auth_status":"Success","event_type":"Network"}')
    assert status == "accepted"
    assert event.protocol == "TCP"

def test_schema_validation_missing_fields():
    event, status = parse_line('{"timestamp":"2023-01-01T12:00:00","source_ip":"1.2.3.4","dest_ip":"5.6.7.8","dest_port":80,"bytes_transferred":100,"packets":1,"auth_status":"Success","event_type":"Network"}')
    assert status == "rejected_validation_error"

def test_schema_validation_invalid_types():
    # bytes_transferred as string
    event, status = parse_line('{"timestamp":"2023-01-01T12:00:00","source_ip":"1.2.3.4","dest_ip":"5.6.7.8","dest_port":80,"protocol":"TCP","bytes_transferred":"abc","packets":1,"auth_status":"Success","event_type":"Network"}')
    assert status == "rejected_validation_error"
    
def test_schema_validation_negative_bytes():
    event, status = parse_line('{"timestamp":"2023-01-01T12:00:00","source_ip":"1.2.3.4","dest_ip":"5.6.7.8","dest_port":80,"protocol":"TCP","bytes_transferred":-10,"packets":1,"auth_status":"Success","event_type":"Network"}')
    assert status == "rejected_validation_error"

def test_schema_validation_malformed_json():
    event, status = parse_line('{"timestamp":"2023-01-01T12:00:00",')
    assert status == "rejected_json_error"

def test_feature_engineering_sliding_window():
    fs = FeatureStore()
    t1 = datetime.fromisoformat("2023-01-01T12:00:00")
    t2 = datetime.fromisoformat("2023-01-01T12:00:10")
    t3 = datetime.fromisoformat("2023-01-01T12:02:00") # Outside 60s window
    
    e1 = TelemetryEvent(timestamp=t1, source_ip="1.1.1.1", dest_ip="2.2.2.2", dest_port=80, protocol="TCP", bytes_transferred=100, packets=1, auth_status="Success", event_type="Network")
    e2 = TelemetryEvent(timestamp=t2, source_ip="1.1.1.1", dest_ip="2.2.2.3", dest_port=80, protocol="TCP", bytes_transferred=200, packets=2, auth_status="Success", event_type="Network")
    
    fs.add_events([e1, e2])
    
    features = fs.compute_features(t2, "1.1.1.1")
    assert features["event_count"] == 2
    assert features["unique_destinations"] == 2
    
    # Prune old events using a current time far in the future
    fs.clean_old_events(t3)
    features_pruned = fs.compute_features(t3, "1.1.1.1")
    assert features_pruned["event_count"] == 0

def test_feature_engineering_brute_force():
    fs = FeatureStore()
    t1 = datetime.fromisoformat("2023-01-01T12:00:00")
    events = [
        TelemetryEvent(timestamp=t1, source_ip="1.1.1.1", dest_ip="2.2.2.2", dest_port=22, protocol="TCP", bytes_transferred=100, packets=1, auth_status="Failure", event_type="Authentication")
        for _ in range(50)
    ]
    fs.add_events(events)
    features = fs.compute_features(t1, "1.1.1.1")
    assert features["failed_logins"] == 50
    assert features["success_failure_ratio"] == 0.0

def test_risk_scoring_determinism():
    features = {"failed_logins": 55, "unique_ports": 0, "bytes_transferred": 0}
    risk1 = compute_risk_score(0.9, "Brute Force", 0.9, features)
    risk2 = compute_risk_score(0.9, "Brute Force", 0.9, features)
    assert risk1 == risk2
    assert risk1 >= 71 # Malicious
    
def test_risk_scoring_boundaries():
    assert map_risk_level(0) == "Normal"
    assert map_risk_level(30) == "Normal"
    assert map_risk_level(31) == "Suspicious"
    assert map_risk_level(70) == "Suspicious"
    assert map_risk_level(71) == "Malicious"
    assert map_risk_level(100) == "Malicious"

def test_explainability_output():
    features = {"failed_logins": 55, "connection_rate": 15.0}
    evidence = generate_evidence(features, 85, "Brute Force")
    assert "failed_logins=55" in evidence
    assert "connection_rate=15.0/sec" in evidence
    assert "Risk 85" in evidence

def test_api_health():
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}

def test_api_alerts_empty():
    client = TestClient(app)
    response = client.get("/alerts")
    assert response.status_code == 200
    assert len(response.json()) == 0

def test_sqlite_persistence():
    db = SessionLocal()
    alert = Alert(
        source_ip="8.8.8.8",
        threat_category="Port Scan",
        risk_score=90,
        risk_level="Malicious",
        evidence="unique_ports=100",
        raw_telemetry="{}"
    )
    db.add(alert)
    db.commit()
    
    saved_alert = db.query(Alert).filter_by(source_ip="8.8.8.8").first()
    assert saved_alert is not None
    assert saved_alert.risk_score == 90
    db.close()
