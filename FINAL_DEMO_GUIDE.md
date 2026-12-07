# S.H.I.E.L.D Final Demo Guide

## 1. Project Overview
S.H.I.E.L.D is a dual-layer cybersecurity sentinel designed to ingest network telemetry, extract behavioral features in a sliding temporal window, and detect zero-day or known threat signatures using an Isolation Forest and Random Forest. It deterministicly scores risks from 0–100, provides concrete feature-level evidence, persists alerts to SQLite for dashboarding, and enforces `--max-risk` guardrails that autonomously block threats.

## 2. System Architecture
**DETECT** $\\rightarrow$ **CLASSIFY** $\\rightarrow$ **EXPLAIN** $\\rightarrow$ **SCORE** $\\rightarrow$ **AUDIT** $\\rightarrow$ **ENFORCE**
- **Ingestion**: Pydantic validated JSONL streams.
- **Engine**: 60s sliding window extracting behavioral metadata.
- **Layer 1**: Isolation Forest (calculates spatial anomaly deviation).
- **Layer 2**: Random Forest (classifies Brute Force, Exfiltration, etc.).
- **Scoring**: $w_1$(Anomaly) + $w_2$(Classification) + $w_3$(Heuristics).
- **Action**: Dashboard aggregation via Streamlit + `--max-risk` CLI guardrail.

## 3. Exact Installation Commands
```bash
python -m venv venv
# Windows: venv\Scripts\activate
# Unix: source venv/bin/activate
pip install -r requirements.txt
python -m shield.data.synthetic
python -m shield.data.synthetic stream
```

## 4. Exact Model-Training Commands
```bash
python -m shield.models.train data/training_data.csv
```

## 5. Exact Dashboard Command
*(Run in Terminal 1)*
```bash
streamlit run shield/dashboard/app.py --server.headless true
```

## 6. Exact API Command
*(Run in Terminal 2)*
```bash
uvicorn shield.api.main:app --reload
```

## 7. Exact Normal-Traffic Demo Command
*(Run in Terminal 3)*
```bash
python -m shield.api.cli run --input data/normal.jsonl
```

## 8. Exact Brute-Force Demo Command
*(Run in Terminal 3)*
```bash
python -m shield.api.cli run --input data/bruteforce.jsonl
```

## 9. Exact Data-Exfiltration Policy Command
*(Run in Terminal 3)*
```bash
python -m shield.api.cli run --input data/exfiltration.jsonl --max-risk 50
```

## 10. Expected Output for Each Command
- **Normal**: Silently processes the file. No alerts printed. `Exit Code: 0`.
- **Brute Force**: Prints `ALERT: Risk 68: Suspicious (Brute Force). Evidence: failed_logins=X (threshold > 10)`. `Exit Code: 0`.
- **Exfiltration**: Prints `CRITICAL - POLICY VIOLATION... exceeds MAX_RISK=50. Exiting.`. `Exit Code: 1`.

## 11. Expected Dashboard Behavior
- **Normal**: Dashboard remains quiet.
- **Brute Force/Exfiltration**: Charts update in real-time. The Alerts table populates with the threat category, the exact 0–100 risk score, and the specific raw evidence (e.g. `bytes_transferred=2000000`).

## 12. Expected Exit Code
- Exfiltration with `--max-risk 50` will enforce the policy guardrail and return **Exit Code 1**.

## 13. 3–5 Minute Speaking Script
**Opening Hook (0:30):** "Security teams drown in thousands of vague 'anomalous behavior' alerts with zero context. We built S.H.I.E.L.D. as an end-to-end sentinel that classifies threats, scores risk deterministically, explains *why* it flagged the behavior, and autonomously enforces guardrails."
**Architecture (1:00):** "Telemetry streams in, is validated by Pydantic, and passed into a temporal sliding window. This feeds our dual-layer intelligence: Isolation Forest for zero-days, Random Forest for known signatures."
**Explainability & Scoring (1:00):** "Instead of latency-heavy runtime SHAP, S.H.I.E.L.D deterministically extracts the exact observed features that tripped the alarm. It fuses the ML confidence with heuristics into a strict 0–100 risk score."
**Demo - Normal & Attack (1:30):** *(Execute normal, then Brute Force)* "Notice the dashboard. When brute forced, S.H.I.E.L.D explicitly outputs 'failed_logins=55'. Actionable intelligence."
**Demo - Guardrail (1:00):** *(Execute Exfiltration with max-risk)* "S.H.I.E.L.D is operational. When the risk hits our 50 threshold, it logs a critical violation and terminates with Exit Code 1—acting as a kill switch for SOAR platforms."

## 14. 15 Difficult Judge Questions with Technically Honest Answers
1. **F1=1.00? Did you overfit?** No, the synthetic generator uses strict, non-overlapping deterministic thresholds. The model perfectly maps these separable spaces. Real-world F1 would drop.
2. **Train/Test Leakage?** None. `test_data.csv` is completely isolated from `training_data.csv`.
3. **Are you running SHAP in real-time?** No, that causes unacceptable latency. We use deterministic threshold evidence mapped directly to the feature space.
4. **False Positives?** Dampened by the deterministic risk score equation ($w_1, w_2, w_3$).
5. **Why Isolation AND Random Forest?** Random Forest flags known signatures; Isolation Forest catches zero-day deviance.
6. **Risk Scoring?** $30\%$ Anomaly + $50\%$ Classifier + $20\%$ Heuristics, clamped $0-100$.
7. **Does it drop bad JSON?** Yes, Pydantic immediately rejects malformed packets without crashing.
8. **Scalability?** Currently limited by the local Python list sliding window and SQLite database.
9. **Why SQLite?** Zero-dependency deployability for this hackathon prototype.
10. **Low and Slow attacks?** A 60s window misses them. We'd deploy parallel processes with larger windows (e.g. 24h) in production.
11. **Real-world deployment?** As a sidecar to a VPC flow log stream, wired into AWS WAF or iptables.
12. **Class Imbalance?** Mitigated via `class_weight='balanced'` in the Random Forest.
13. **Model Retraining?** The architecture isolates ML logic into `train.py`, allowing hot-swapping `.joblib` artifacts.
14. **Is the guardrail safe?** Configurable via `--max-risk`. Operators set the tolerance.
15. **Why is this better than SIEM?** SIEMs require strict IF-THEN upkeep. S.H.I.E.L.D combines static transparency with spatial ML deviation detection.

## 15. Known Limitations
- Synthetic data generates artificially perfect ML metrics.
- In-memory sliding window limits total maximum throughput.
- SQLite cannot handle massive concurrent write loads.

## 16. Future Improvements
- Migrate temporal window engineering to Apache Flink or Redis.
- Migrate ORM URI to PostgreSQL.
- Train against active VPC flow logs instead of synthetic `Faker` streams.

## 17. Backup Demo Procedure
If the dashboard/API fails:
1. Show the automated test suite: `pytest tests/test_all.py` (proves feature extraction and risk scoring).
2. Open SQLite natively to prove alerts exist.
3. Run `python -m shield.api.cli run --help` to show resilient architecture.

## 18. Final Checklist Before Submission
Ensure `venv/` and `.pytest_cache/` are ignored in your ZIP submission. Ensure `.joblib` files are included or freshly trained!
