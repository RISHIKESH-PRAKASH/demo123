import typer
import json
import os
import sys
from datetime import datetime
from shield.core.ingestion import ingest_file, ingest_stdin
from shield.core.features import FeatureStore, FEATURE_NAMES
from shield.models.anomaly import AnomalyDetector
from shield.models.classifier import ThreatClassifier
from shield.core.risk import compute_risk_score, map_risk_level, enforce_policy
from shield.core.explainability import generate_evidence
from shield.db.database import SessionLocal, Base, engine
from shield.db.models import Alert
from shield.core.logger import logger

app = typer.Typer(no_args_is_help=True)

@app.command()
def info():
    """Display S.H.I.E.L.D information."""
    print("S.H.I.E.L.D Prototype Sentinel")

@app.command()
def run(
    input: str = typer.Option(None, "--input", "-i", help="Input file (jsonl, csv)"),
    stdin: bool = typer.Option(False, "--stdin", help="Read from stdin"),
    max_risk: int = typer.Option(70, "--max-risk", help="Policy guardrail threshold")
):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    
    feature_store = FeatureStore()
    anomaly_detector = AnomalyDetector()
    anomaly_detector.load()
    classifier = ThreatClassifier()
    classifier.load()

    iterator = None
    if stdin:
        iterator = ingest_stdin()
    elif input:
        if not os.path.exists(input):
            logger.error(f"Input file not found: {input}")
            sys.exit(1)
        iterator = ingest_file(input)
    else:
        logger.error("Must provide --input or --stdin")
        sys.exit(1)

    processed_count = 0
    for event, status in iterator:
        if status != "accepted":
            logger.warning(f"Rejected record: {status}")
            continue
            
        processed_count += 1
        feature_store.add_events([event])
        
        current_time = event.timestamp
        features_dict = feature_store.compute_features(current_time, event.source_ip)
        
        import pandas as pd
        X = pd.DataFrame([features_dict], columns=FEATURE_NAMES)
        
        a_prob = anomaly_detector.predict_proba(X)[0]
        c_class, c_conf = classifier.predict(X)
        c_class = c_class[0]
        c_conf = c_conf[0]
        
        risk = compute_risk_score(a_prob, c_class, c_conf, features_dict)
        risk_lvl = map_risk_level(risk)
        
        if risk > 30:
            evidence = generate_evidence(features_dict, risk, c_class)
            logger.info(f"ALERT: {evidence}")
            
            alert = Alert(
                source_ip=event.source_ip,
                threat_category=c_class,
                risk_score=risk,
                risk_level=risk_lvl,
                evidence=evidence,
                raw_telemetry=event.model_dump_json()
            )
            db.add(alert)
            db.commit()
            
            if risk > max_risk:
                logger.critical(f"POLICY VIOLATION: source_ip={event.source_ip} risk_score={risk} exceeds MAX_RISK={max_risk}. Exiting.")
                sys.exit(1)
                
        if processed_count % 100 == 0:
            feature_store.clean_old_events(current_time)

    logger.info(f"Processing complete. Processed {processed_count} events.")
    db.close()

if __name__ == "__main__":
    app()
