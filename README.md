<div align="center">
  <img src="https://img.shields.io/badge/SECURITY-S.H.I.E.L.D-00F0FF?style=for-the-badge&logo=shield&logoColor=white" alt="S.H.I.E.L.D">
  <h1>S.H.I.E.L.D Sentinel</h1>
  <p><b>Advanced Multi-Tenant Cybersecurity SOC & ML Threat Detection Engine</b></p>
</div>

---

## 📌 Project Overview
**S.H.I.E.L.D** is a complete, production-ready cybersecurity sentinel built for the ultimate hackathon demonstration. It ingests raw network telemetry, extracts behavioral features using a 60-second temporal sliding window, and routes the data through a dual-layer Machine Learning pipeline (Isolation Forest + Random Forest) to instantly detect, classify, explain, and score zero-day and known threats.

It features a fully authenticated, multi-tenant **Security Operations Center (SOC) Command Dashboard** built in Streamlit, complete with Role-Based Access Control (RBAC), tenant data isolation, and live telemetry ingestion.

---

## 🚀 Key Features

* **Dual-Layer Machine Learning Pipeline:** Combines Unsupervised Anomaly Detection (Isolation Forest) for zero-day threats with Supervised Threat Classification (Random Forest) for precise attack signatures.
* **Deterministic Risk Scoring:** Aggregates anomaly probabilities, confidence intervals, and heuristic rule penalties into a concrete `0-100` Risk Score.
* **Explainable AI (XAI):** Generates concrete, human-readable evidence strings (e.g., `failed_logins=55`) alongside the ML output to eliminate "black-box" decision-making.
* **Autonomous Guardrails:** Executes with strict policy enforcement; if an event exceeds a configurable `--max-risk` threshold, S.H.I.E.L.D immediately exits with a violation code (Exit Code 1) to act as a kill switch for upstream SOAR platforms.
* **Multi-Tenant SOC Dashboard:** A visually stunning, dark-mode Streamlit dashboard requiring authentication.
* **Complete RBAC:** Secure password hashing (bcrypt), login/logout routing, and separation of duties between `Admin` and `Analyst` roles.
* **Tenant Isolation:** A company's SOC strictly isolates its alerts. Company A cannot access Company B's threat data.

---

## 🏗️ Architecture

1. **Ingestion Layer:** Pydantic validated JSONL/CSV stream parsing.
2. **Feature Engineering:** Sliding temporal window engine caching IPs and tracking frequencies.
3. **Detection Layer:** `AnomalyDetector` & `ThreatClassifier`.
4. **Enforcement Layer:** `compute_risk_score` + CLI runtime exit codes.
5. **Data Persistence:** SQLAlchemy/SQLite `alerts`, `users`, and `companies` tables.
6. **Presentation Layer:** Authenticated Streamlit Web Interface.

---

## 🛠️ Installation & Setup

1. **Clone & Virtual Environment:**
   ```bash
   python -m venv venv
   # Windows
   venv\Scripts\activate
   # Unix/MacOS
   source venv/bin/activate
   ```

2. **Install Dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Generate Synthetic Data & Train Models:**
   *Generate the datasets and train the ML models before launching the app.*
   ```bash
   python -m shield.data.synthetic
   python -m shield.models.anomaly
   python -m shield.models.classifier
   ```

---

## 🖥️ Running the Platform

### 1. Launch the SOC Command Center (UI)
```bash
streamlit run shield/dashboard/app.py --server.port 8501
```
* **Step 1:** Open `http://localhost:8501` in your browser.
* **Step 2:** Click the **Register Company** tab to create your organization and Admin account.
* **Step 3:** Log in with your new Admin credentials.
* **Step 4:** Navigate to **Telemetry Ingestion** to upload telemetry files (e.g., `data/normal.jsonl`) or view the Dashboard.

### 2. Headless CLI Ingestion (Automated Mode)
Run the pipeline directly from the terminal. Alerts will automatically appear in the dashboard of the logged-in company.
```bash
python -m shield.api.cli run --input data/bruteforce.jsonl
```

### 3. Policy Enforcement (Guardrails)
Simulate a severe data exfiltration attack that triggers the `--max-risk 50` kill switch:
```bash
python -m shield.api.cli run --input data/exfiltration.jsonl --max-risk 50
```

---

## 🧪 Testing

The repository maintains rigorous quality control with a comprehensive `pytest` suite ensuring 100% reliability of the ingestion, parsing, authentication, RBAC, and ML scoring mechanisms.

```bash
pytest
```

---
*Built for the ultimate hackathon showcase.*
