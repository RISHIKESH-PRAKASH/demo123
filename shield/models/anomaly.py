import joblib
import os
from sklearn.ensemble import IsolationForest
from shield.core.config import settings

class AnomalyDetector:
    def __init__(self):
        self.model = IsolationForest(contamination=0.05, random_state=42)
        self.model_path = os.path.join(settings.MODEL_DIR, "anomaly_model.joblib")
        self.is_trained = False

    def train(self, X):
        self.model.fit(X)
        self.is_trained = True
        os.makedirs(settings.MODEL_DIR, exist_ok=True)
        joblib.dump(self.model, self.model_path)

    def load(self):
        if os.path.exists(self.model_path):
            self.model = joblib.load(self.model_path)
            self.is_trained = True

    def predict_proba(self, X):
        if not self.is_trained:
            return [0.0] * len(X)
        # Isolation Forest decision_function returns raw anomaly score
        # Lower means more abnormal. 
        # We want probability 0-1 where 1 is anomalous.
        scores = self.model.decision_function(X)
        probs = []
        for s in scores:
            # Shift and scale so lower score = higher probability
            p = 0.5 - s
            probs.append(max(0.0, min(1.0, p)))
        return probs
