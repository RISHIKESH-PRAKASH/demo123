import pandas as pd
from shield.models.anomaly import AnomalyDetector
from shield.models.classifier import ThreatClassifier
from shield.core.features import FEATURE_NAMES

def train_models(csv_path: str):
    print(f"Loading data from {csv_path}...")
    df = pd.read_csv(csv_path)
    
    X = df[FEATURE_NAMES]
    y = df['threat_category']
    
    print("Training Anomaly Detector...")
    anomaly_detector = AnomalyDetector()
    anomaly_detector.train(X)
    print("Anomaly Detector trained and saved.")
    
    print("Training Threat Classifier...")
    classifier = ThreatClassifier()
    classifier.train(X, y)
    print("Threat Classifier trained and saved.")

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        train_models(sys.argv[1])
    else:
        print("Usage: python -m shield.models.train <data.csv>")
