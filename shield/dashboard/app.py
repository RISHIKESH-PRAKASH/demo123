import streamlit as st
import pandas as pd
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import os
import sys
import altair as alt

sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from shield.core.config import settings
from shield.db.models import Company, User, Alert, Base

st.set_page_config(page_title="S.H.I.E.L.D | SOC Command Center", layout="wide", initial_sidebar_state="expanded")

# --- CSS STYLING ---
st.markdown("""
<style>
    .stApp { background-color: #0B0F19; color: #E2E8F0; }
    .block-container { padding-top: 1rem; padding-bottom: 1rem; }
    .soc-header {
        font-family: 'Courier New', monospace; padding: 1.5rem;
        background: linear-gradient(90deg, #111827 0%, #1F2937 100%);
        border-bottom: 2px solid #00F0FF; border-radius: 8px 8px 0 0;
        margin-bottom: 1.5rem; display: flex; justify-content: space-between; align-items: center;
        box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.3);
    }
    .soc-title { color: #00F0FF; margin: 0; font-size: 2.2rem; font-weight: 800; text-transform: uppercase; letter-spacing: 2px; }
    .soc-subtitle { color: #94A3B8; margin: 0; font-size: 0.95rem; letter-spacing: 1px; }
    .status-indicator {
        display: inline-block; padding: 0.5rem 1rem; background-color: rgba(16, 185, 129, 0.1);
        border: 1px solid #10B981; color: #10B981; border-radius: 4px; font-weight: bold;
        font-family: 'Courier New', monospace; animation: pulse 2s infinite;
    }
    @keyframes pulse { 0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.4); } 70% { box-shadow: 0 0 0 10px rgba(16, 185, 129, 0); } 100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); } }
    .kpi-card { background-color: #111827; border: 1px solid #1F2937; border-left: 4px solid #334155; border-radius: 6px; padding: 1.5rem; text-align: center; box-shadow: 0 2px 4px rgba(0,0,0,0.2); }
    .kpi-title { color: #94A3B8; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 1.5px; margin-bottom: 0.75rem; }
    .kpi-value { font-size: 2.8rem; font-weight: 700; font-family: 'Courier New', monospace; margin: 0; line-height: 1; }
    .val-normal { color: #00F0FF; border-left-color: #00F0FF; }
    .val-suspicious { color: #FF9F1C; border-left-color: #FF9F1C; }
    .val-malicious { color: #FF2A2A; border-left-color: #FF2A2A; }
    .panel-header { color: #E2E8F0; border-bottom: 1px solid #334155; padding-bottom: 0.5rem; margin-top: 1rem; margin-bottom: 1.5rem; font-family: 'Courier New', monospace; font-size: 1.25rem; text-transform: uppercase; letter-spacing: 1px; }
    .evidence-panel { background-color: #111827; border: 1px solid #334155; border-radius: 6px; padding: 1.5rem; height: 100%; min-height: 400px; }
    .evidence-log { background-color: #0B0F19; padding: 1rem; border-radius: 4px; border-left: 4px solid #FF2A2A; font-family: 'Courier New', monospace; font-size: 0.9rem; color: #E2E8F0; white-space: pre-wrap; word-wrap: break-word; }
</style>
""", unsafe_allow_html=True)

# --- DB & SESSION SETUP ---
@st.cache_resource
def get_db_engine():
    db_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), settings.DB_PATH)
    engine = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(engine)
    return engine

engine = get_db_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

if 'user_id' not in st.session_state:
    st.session_state['user_id'] = None
    st.session_state['role'] = None
    st.session_state['company_id'] = None

# --- AUTH & REGISTRATION PAGES ---
def login_page():
    st.markdown('<div class="soc-header"><div><h1 class="soc-title">S.H.I.E.L.D. PLATFORM</h1><p class="soc-subtitle">Authentication Required</p></div></div>', unsafe_allow_html=True)
    
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        tab1, tab2 = st.tabs(["Login", "Register Company"])
        
        with tab1:
            st.subheader("Analyst Login")
            with st.form("login_form"):
                username = st.text_input("Username", placeholder="Enter username")
                password = st.text_input("Password", type="password", placeholder="Enter password")
                submitted = st.form_submit_button("Authenticate")
                
                if submitted:
                    db = next(get_db())
                    user = db.query(User).filter(User.username == username).first()
                    if user and user.verify_password(password):
                        st.session_state['user_id'] = user.id
                        st.session_state['role'] = user.role
                        st.session_state['company_id'] = user.company_id
                        st.success("Authentication successful.")
                        st.rerun()
                    else:
                        st.error("Invalid credentials.")
                        
        with tab2:
            st.subheader("New Organization Setup")
            with st.form("register_form"):
                company_name = st.text_input("Company Name", placeholder="Enter company name")
                admin_user = st.text_input("Admin Username", placeholder="Enter admin username")
                admin_pass = st.text_input("Admin Password", type="password", placeholder="Enter admin password")
                reg_submitted = st.form_submit_button("Register & Setup Workspace")
                
                if reg_submitted:
                    db = next(get_db())
                    if db.query(Company).filter(Company.name == company_name).first():
                        st.error("Company name already exists.")
                    elif db.query(User).filter(User.username == admin_user).first():
                        st.error("Username already taken.")
                    elif not company_name or not admin_user or not admin_pass:
                        st.error("All fields are required.")
                    else:
                        new_comp = Company(name=company_name)
                        db.add(new_comp)
                        db.commit()
                        db.refresh(new_comp)
                        
                        new_user = User(
                            username=admin_user, 
                            hashed_password=User.get_password_hash(admin_pass),
                            role="admin",
                            company_id=new_comp.id
                        )
                        db.add(new_user)
                        db.commit()
                        st.success("Workspace created. You can now login.")

# --- DASHBOARD PAGE ---
def dashboard_page():
    st.markdown("""
    <div class="soc-header">
        <div>
            <h1 class="soc-title">S.H.I.E.L.D. COMMAND</h1>
            <p class="soc-subtitle">Sentinel Threat Intelligence & Autonomous Policy Enforcement</p>
        </div>
        <div class="status-indicator">● SYSTEM ONLINE</div>
    </div>
    """, unsafe_allow_html=True)

    db = next(get_db())
    # For hackathon demo, we associate alerts with the logged-in company.
    # Since CLI might ingest without company_id (or we leave it null), 
    # we'll fetch alerts either belonging to the company or global (null) to make the demo work.
    alerts = db.query(Alert).filter((Alert.company_id == st.session_state['company_id']) | (Alert.company_id == None)).order_by(Alert.timestamp.desc()).all()
    
    if not alerts:
        st.info("Awaiting telemetry. No alerts present for this organization.")
        return

    df = pd.DataFrame([{
        "timestamp": a.timestamp,
        "source_ip": a.source_ip,
        "threat_category": a.threat_category,
        "risk_score": a.risk_score,
        "risk_level": a.risk_level,
        "evidence": a.evidence
    } for a in alerts])
    df['timestamp'] = pd.to_datetime(df['timestamp'])

    total_alerts = len(df)
    malicious_alerts = len(df[df['risk_level'] == 'Malicious'])
    suspicious_alerts = len(df[df['risk_level'] == 'Suspicious'])
    max_risk = df['risk_score'].max()
    
    max_risk_css = "val-malicious" if max_risk > 70 else ("val-suspicious" if max_risk > 30 else "val-normal")
    
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown(f'<div class="kpi-card val-normal"><div class="kpi-title">Total Alerts</div><div class="kpi-value val-normal">{total_alerts}</div></div>', unsafe_allow_html=True)
    with col2:
        st.markdown(f'<div class="kpi-card val-suspicious"><div class="kpi-title">Suspicious Alerts</div><div class="kpi-value val-suspicious">{suspicious_alerts}</div></div>', unsafe_allow_html=True)
    with col3:
        st.markdown(f'<div class="kpi-card val-malicious"><div class="kpi-title">Malicious Alerts</div><div class="kpi-value val-malicious">{malicious_alerts}</div></div>', unsafe_allow_html=True)
    with col4:
        st.markdown(f'<div class="kpi-card {max_risk_css}"><div class="kpi-title">Highest Risk</div><div class="kpi-value {max_risk_css}">{max_risk}</div></div>', unsafe_allow_html=True)
        
    st.markdown("<br>", unsafe_allow_html=True)
    
    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        st.markdown('<div class="panel-header">Risk Monitor (0-100 Scale)</div>', unsafe_allow_html=True)
        risk_dist = df['risk_score'].value_counts().reset_index()
        risk_dist.columns = ['Risk Score', 'Count']
        base = alt.Chart(risk_dist).encode(x=alt.X('Risk Score:Q', scale=alt.Scale(domain=[0, 100]), title='Risk Score'), y=alt.Y('Count:Q', title='Frequency'), tooltip=['Risk Score', 'Count'])
        bars = base.mark_bar(color='#00F0FF', opacity=0.8, size=15)
        rule_suspicious = alt.Chart(pd.DataFrame({'x': [30]})).mark_rule(color='#FF9F1C', strokeWidth=2, strokeDash=[4, 4]).encode(x='x:Q')
        rule_malicious = alt.Chart(pd.DataFrame({'x': [70]})).mark_rule(color='#FF2A2A', strokeWidth=2, strokeDash=[4, 4]).encode(x='x:Q')
        chart = (bars + rule_suspicious + rule_malicious).properties(height=320).configure_view(strokeWidth=0)
        st.altair_chart(chart, width='stretch', theme="streamlit")

    with chart_col2:
        st.markdown('<div class="panel-header">Threat Classifications</div>', unsafe_allow_html=True)
        threat_dist = df['threat_category'].value_counts().reset_index()
        threat_dist.columns = ['Threat Category', 'Count']
        pie = alt.Chart(threat_dist).mark_arc(innerRadius=60, cornerRadius=3).encode(theta=alt.Theta(field="Count", type="quantitative"), color=alt.Color(field="Threat Category", type="nominal"), tooltip=['Threat Category', 'Count']).properties(height=320).configure_view(strokeWidth=0)
        st.altair_chart(pie, width='stretch', theme="streamlit")

    st.markdown("<br>", unsafe_allow_html=True)
    bottom_col1, bottom_col2 = st.columns([2, 1])
    with bottom_col1:
        st.markdown('<div class="panel-header">Real-Time Threat Intelligence</div>', unsafe_allow_html=True)
        display_df = df[['timestamp', 'risk_score', 'risk_level', 'threat_category', 'source_ip', 'evidence']].copy()
        display_df['timestamp'] = display_df['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        display_df.rename(columns={'timestamp': 'Timestamp', 'risk_score': 'Risk', 'risk_level': 'Level', 'threat_category': 'Classification', 'source_ip': 'Source IP', 'evidence': 'Evidence'}, inplace=True)
        st.dataframe(display_df, width='stretch', height=450, hide_index=True)
        
    with bottom_col2:
        st.markdown('<div class="panel-header">Evidence & Explainability</div>', unsafe_allow_html=True)
        highest_alert = df.loc[df['risk_score'].idxmax()]
        lvl_color = "#FF2A2A" if highest_alert['risk_score'] > 70 else "#FF9F1C"
        
        st.markdown(f"""
<div class="evidence-panel">
<h4 style="color: #00F0FF; margin-top: 0; font-family: 'Courier New', monospace; font-weight: bold;">PRIORITY TARGET PROFILE</h4>
<div style="margin-bottom: 1.5rem;"><div style="color: #94A3B8; font-size: 0.85rem; text-transform: uppercase;">Source IP</div><div style="color: #E2E8F0; font-family: monospace; font-size: 1.1rem;">{highest_alert['source_ip']}</div></div>
<div style="margin-bottom: 1.5rem;"><div style="color: #94A3B8; font-size: 0.85rem; text-transform: uppercase;">Classification</div><div style="color: {lvl_color}; font-size: 1.1rem; font-weight: bold;">{highest_alert['threat_category']}</div></div>
<div style="margin-bottom: 1.5rem;"><div style="color: #94A3B8; font-size: 0.85rem; text-transform: uppercase;">Risk Score</div><div style="color: {lvl_color}; font-size: 1.5rem; font-family: monospace; font-weight: bold;">{highest_alert['risk_score']} / 100</div></div>
<hr style="border-color: #334155; margin: 1.5rem 0;">
<h5 style="color: #00F0FF; margin-bottom: 0.75rem; font-family: 'Courier New', monospace;">DETERMINISTIC EVIDENCE LOG</h5>
<div class="evidence-log">{highest_alert['evidence']}</div>
<hr style="border-color: #334155; margin: 1.5rem 0;">
<h5 style="color: #10B981; margin-bottom: 0.25rem; font-family: 'Courier New', monospace; font-size: 0.9rem;">> ENFORCEMENT ACTIVE</h5>
<p style="color: #94A3B8; font-size: 0.8rem; margin: 0;">Automated `--max-risk` guardrails will terminate malicious connections autonomously.</p>
</div>
""", unsafe_allow_html=True)

# --- USER MANAGEMENT PAGE ---
def management_page():
    st.markdown('<div class="soc-header"><div><h1 class="soc-title">WORKSPACE MANAGEMENT</h1><p class="soc-subtitle">Identity & Access Control</p></div></div>', unsafe_allow_html=True)
    db = next(get_db())
    
    comp = db.query(Company).filter(Company.id == st.session_state['company_id']).first()
    st.subheader(f"Organization: {comp.name}")
    
    st.markdown('<div class="panel-header">Authorized Users</div>', unsafe_allow_html=True)
    users = db.query(User).filter(User.company_id == comp.id).all()
    user_data = [{"ID": u.id, "Username": u.username, "Role": u.role.upper()} for u in users]
    st.table(pd.DataFrame(user_data))
    
    st.markdown('<div class="panel-header">Add New Analyst</div>', unsafe_allow_html=True)
    with st.form("add_user_form"):
        new_u = st.text_input("Username", placeholder="Enter username")
        new_p = st.text_input("Password", type="password", placeholder="Enter password")
        role = st.selectbox("Role", ["analyst", "admin"])
        sub = st.form_submit_button("Provision User")
        
        if sub:
            if db.query(User).filter(User.username == new_u).first():
                st.error("Username already exists.")
            elif not new_u or not new_p:
                st.error("Required fields missing.")
            else:
                user = User(username=new_u, hashed_password=User.get_password_hash(new_p), role=role, company_id=comp.id)
                db.add(user)
                db.commit()
                st.success("User provisioned.")
                st.rerun()
                
    st.markdown('<div class="panel-header">Revoke Access</div>', unsafe_allow_html=True)
    with st.form("delete_user_form"):
        del_u = st.selectbox("Select User", [u.username for u in users if u.id != st.session_state['user_id']])
        del_sub = st.form_submit_button("Revoke", type="primary")
        if del_sub:
            if del_u:
                user_to_del = db.query(User).filter(User.username == del_u).first()
                db.delete(user_to_del)
                db.commit()
                st.success(f"Access revoked for {del_u}")
                st.rerun()

# --- TELEMETRY INGESTION PAGE ---
def ingestion_page():
    st.markdown('<div class="soc-header"><div><h1 class="soc-title">TELEMETRY INGESTION</h1><p class="soc-subtitle">Data Pipeline & Analysis</p></div></div>', unsafe_allow_html=True)
    
    st.markdown('<div class="panel-header">Upload Telemetry</div>', unsafe_allow_html=True)
    uploaded_file = st.file_uploader("Upload JSONL or CSV telemetry", type=['jsonl', 'csv'])
    
    if uploaded_file is not None:
        if st.button("Process Telemetry"):
            import tempfile
            import os
            from shield.core.ingestion import ingest_file
            from shield.core.features import FeatureStore, FEATURE_NAMES
            from shield.models.anomaly import AnomalyDetector
            from shield.models.classifier import ThreatClassifier
            from shield.core.risk import compute_risk_score, map_risk_level
            from shield.core.explainability import generate_evidence
            from shield.db.models import Alert
            import pandas as pd
            
            with tempfile.NamedTemporaryFile(delete=False, suffix=uploaded_file.name) as tmp:
                tmp.write(uploaded_file.getvalue())
                tmp_path = tmp.name
                
            db = next(get_db())
            
            feature_store = FeatureStore()
            anomaly_detector = AnomalyDetector()
            anomaly_detector.load()
            classifier = ThreatClassifier()
            classifier.load()
            
            processed_count = 0
            rejected_count = 0
            alerts_generated = 0
            
            try:
                iterator = ingest_file(tmp_path)
                
                for event, status in iterator:
                    if status != "accepted":
                        rejected_count += 1
                        continue
                        
                    processed_count += 1
                    feature_store.add_events([event])
                    
                    current_time = event.timestamp
                    features_dict = feature_store.compute_features(current_time, event.source_ip)
                    
                    X = pd.DataFrame([features_dict], columns=FEATURE_NAMES)
                    
                    a_prob = anomaly_detector.predict_proba(X)[0]
                    c_class, c_conf = classifier.predict(X)
                    c_class = c_class[0]
                    c_conf = c_conf[0]
                    
                    risk = compute_risk_score(a_prob, c_class, c_conf, features_dict)
                    risk_lvl = map_risk_level(risk)
                    
                    if risk > 30:
                        evidence = generate_evidence(features_dict, risk, c_class)
                        
                        alert = Alert(
                            source_ip=event.source_ip,
                            threat_category=c_class,
                            risk_score=risk,
                            risk_level=risk_lvl,
                            evidence=evidence,
                            raw_telemetry=event.model_dump_json(),
                            company_id=st.session_state['company_id']
                        )
                        db.add(alert)
                        alerts_generated += 1
                        
                    if processed_count % 100 == 0:
                        feature_store.clean_old_events(current_time)
                
                db.commit()
                st.success("Ingestion complete.")
                st.info(f"Records received: {processed_count + rejected_count} | Valid: {processed_count} | Rejected: {rejected_count} | Alerts Generated: {alerts_generated}")
                st.session_state['refresh_dashboard'] = True
            except Exception as e:
                st.error(f"Error processing telemetry: {str(e)}")
            finally:
                os.remove(tmp_path)

# --- MAIN ROUTING ---
if not st.session_state.get('user_id'):
    login_page()
else:
    with st.sidebar:
        st.title("🛡️ S.H.I.E.L.D")
        db = next(get_db())
        user_info = db.query(User).filter(User.id == st.session_state['user_id']).first()
        st.write(f"**User:** {user_info.username}")
        st.write(f"**Role:** {user_info.role.upper()}")
        st.divider()
        
        nav_options = ["Dashboard", "Telemetry Ingestion"]
        if user_info.role == "admin":
            nav_options.append("Company Management")
            
        selection = st.radio("Navigation", nav_options)
        
        if st.session_state.get('refresh_dashboard') and selection == "Dashboard":
            st.session_state['refresh_dashboard'] = False
            
        st.divider()
        if st.button("Logout"):
            st.session_state['user_id'] = None
            st.session_state['role'] = None
            st.session_state['company_id'] = None
            st.rerun()
            
    if selection == "Dashboard":
        dashboard_page()
    elif selection == "Telemetry Ingestion":
        ingestion_page()
    elif selection == "Company Management":
        management_page()
