from shield.core.risk import map_risk_level

def generate_evidence(features: dict, risk_score: int, threat_class: str) -> str:
    evidence_parts = []
    
    if features.get('failed_logins', 0) > 10:
        evidence_parts.append(f"failed_logins={features['failed_logins']} (threshold > 10)")
    if features.get('unique_ports', 0) > 20:
        evidence_parts.append(f"unique_ports={features['unique_ports']} (threshold > 20)")
    if features.get('unique_destinations', 0) > 10:
        evidence_parts.append(f"unique_destinations={features['unique_destinations']} (threshold > 10)")
    if features.get('bytes_transferred', 0) > 500000:
        evidence_parts.append(f"bytes_transferred={features['bytes_transferred']} (high bandwidth)")
    if features.get('connection_rate', 0) > 10:
        evidence_parts.append(f"connection_rate={features['connection_rate']:.1f}/sec (high frequency)")
        
    if not evidence_parts:
        sorted_feats = sorted(features.items(), key=lambda x: x[1], reverse=True)
        top_3 = [f"{k}={v}" for k, v in sorted_feats[:3] if v > 0]
        evidence_parts.extend(top_3)
        
    evidence_str = ", ".join(evidence_parts) if evidence_parts else "Behavior anomalous relative to baseline."
    
    return f"Risk {risk_score}: {map_risk_level(risk_score)} ({threat_class}). Evidence: {evidence_str}"
