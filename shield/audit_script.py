import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
from shield.models.anomaly import AnomalyDetector
from shield.models.classifier import ThreatClassifier
from shield.core.features import FEATURE_NAMES

def evaluate_models():
    print("--- ML EVALUATION ---")
    df = pd.read_csv("data/test_data.csv")
    
    X_test = df[FEATURE_NAMES]
    y_test = df['threat_category']
    
    print("Class distribution in test set:")
    print(y_test.value_counts())
    
    classifier = ThreatClassifier()
    classifier.load()
    
    anomaly = AnomalyDetector()
    anomaly.load()
    
    preds, confs = classifier.predict(X_test)
    print("\nClassification Report:")
    print(classification_report(y_test, preds))
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, preds))
    
    # Anomaly behavior
    probs = anomaly.predict_proba(X_test)
    print("\nAnomaly Probabilities (min, max, mean):")
    print(min(probs), max(probs), sum(probs)/len(probs))
    
if __name__ == "__main__":
    evaluate_models()
