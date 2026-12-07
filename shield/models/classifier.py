import joblib
import os
from sklearn.ensemble import RandomForestClassifier
from shield.core.config import settings

class ThreatClassifier:
    def __init__(self):
        self.model = RandomForestClassifier(n_estimators=100, class_weight='balanced', random_state=42)
        self.model_path = os.path.join(settings.MODEL_DIR, "classifier_model.joblib")
        self.classes_ = ["Normal", "Port Scan", "Brute Force", "Lateral Movement", "Data Exfiltration"]
        self.is_trained = False

    def train(self, X, y):
        self.model.fit(X, y)
        self.classes_ = list(self.model.classes_)
        self.is_trained = True
        os.makedirs(settings.MODEL_DIR, exist_ok=True)
        joblib.dump(self.model, self.model_path)

    def load(self):
        if os.path.exists(self.model_path):
            self.model = joblib.load(self.model_path)
            self.classes_ = list(self.model.classes_)
            self.is_trained = True

    def predict(self, X):
        if not self.is_trained:
            return ["Normal"] * len(X), [0.0] * len(X)
        
        preds = self.model.predict(X)
        probs = self.model.predict_proba(X)
        max_probs = probs.max(axis=1)
        return preds, max_probs
