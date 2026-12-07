from shield.core.config import settings
from shield.core.logger import logger

def calculate_heuristic_penalty(features: dict) -> int:
    penalty = 0
    if features.get('failed_logins', 0) > 50:
        penalty += 20
    if features.get('unique_ports', 0) > 50:
        penalty += 20
    if features.get('unique_destinations', 0) > 20:
        penalty += 20
    if features.get('bytes_transferred', 0) > 1000000: # 1MB in window
        penalty += 15
    return min(penalty, 100)

def map_risk_level(risk_score: int) -> str:
    if risk_score <= 30:
        return "Normal"
    elif risk_score <= 70:
        return "Suspicious"
    else:
        return "Malicious"

def compute_risk_score(anomaly_prob: float, classifier_class: str, classifier_conf: float, features: dict) -> int:
    w1, w2, w3 = 30, 50, 20
    
    c_score = 0
    if classifier_class != "Normal":
        c_score = classifier_conf * w2
        
    a_score = anomaly_prob * w1
    
    h_score = (calculate_heuristic_penalty(features) / 100.0) * w3
    
    raw_risk = a_score + c_score + h_score
    
    # Floor to 0, ceil to 100
    risk = int(min(max(raw_risk, 0), 100))
    return risk

def enforce_policy(risk_score: int, source_ip: str):
    if risk_score > settings.MAX_RISK_THRESHOLD:
        logger.critical(f"POLICY VIOLATION: source_ip={source_ip} risk_score={risk_score} exceeds MAX_RISK={settings.MAX_RISK_THRESHOLD}. Exiting.")
        import sys
        sys.exit(1)
