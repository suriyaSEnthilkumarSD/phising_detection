import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import time
import math
import re
import pickle
import os
from PIL import Image
from datetime import datetime
from urllib.parse import urlparse
import joblib
import xgboost as xgb

# Import your custom OCR Engine
from ocr_chaser import analyze_with_ocr

# --- PAGE CONFIGURATION ---
st.set_page_config(page_title="Phish-Chaser Threat Intel", page_icon="🛡️", layout="wide")

# --- MODEL CACHING ---
# We use @st.cache_resource so the large ML models only load once when the app starts, not every time you click a button!
@st.cache_resource
def load_ml_models():
    # Use the exact paths you provided
    rf_path = r"E:\phishing website\datasets\module1\random_forest\random_forest_lexical_stage1.pkl"
    xgb_path = r"E:\phishing website\datasets\module1\xgboost\xgboost_lexical_stage1.pkl"
    
    rf_model = None
    xgb_model = None
    
    try:
        # 1. Load Random Forest (Try joblib first, fallback to pickle)
        try:
            rf_model = joblib.load(rf_path)
        except Exception:
            rf_model = pickle.load(open(rf_path, "rb"))

        # 2. Load XGBoost (Try native loader first, fallback to pickle)
        try:
            xgb_model = xgb.XGBClassifier()
            xgb_model.load_model(xgb_path)
        except Exception:
            try:
                xgb_model = joblib.load(xgb_path)
            except Exception:
                xgb_model = pickle.load(open(xgb_path, "rb"))
                
        return rf_model, xgb_model
        
    except Exception as e:
        st.error(f"Failed to load ML models. Error: {e}")
        return None, None

rf_model, xgb_model = load_ml_models()

# --- LEXICAL FEATURE ENGINE ---
def calculate_entropy(text):
    if not text: return 0
    entropy = 0
    for x in set(text):
        p_x = float(text.count(x)) / len(text)
        entropy += - p_x * math.log2(p_x)
    return entropy

def extract_all_features(url):
    if not url.startswith(('http://', 'https://')):
        url_to_parse = 'http://' + url
    else:
        url_to_parse = url
        
    parsed = urlparse(url_to_parse)
    domain = parsed.netloc.lower() # 1. Make sure it is lowercase
    
    # --- THE FIX: STRIP 'WWW.' ---
    # 2. If it starts with www., chop off the first 4 characters
    if domain.startswith('www.'):
        domain = domain[4:]
        
    path = parsed.path
    query = parsed.query
    fragment = parsed.fragment
    
    special_chars = r'[@_!#$%^&*()<>?/\|}{~:=]'
    domain_parts = domain.split('.')
    subdomains = domain_parts[:-2] if len(domain_parts) > 2 else []
    
    features = {
        'url_length': len(url),
        'num_dots_url': url.count('.'),
        'has_repeated_digits_url': 1 if re.search(r'\d{3,}', url) else 0,
        'num_special_chars_url': len(re.findall(special_chars, url)),
        'num_hyphens_url': url.count('-'),
        'num_slashes_url': url.count('/'),
        'num_underscores_url': url.count('_'),
        'num_question_marks_url': url.count('?'),
        'num_equal_signs_url': url.count('='),
        'num_dollar_signs_url': url.count('$'),
        'num_exclamation_marks_url': url.count('!'),
        'num_hashtags_url': url.count('#'),
        'num_percent_signs_url': url.count('%'),
        'domain_length': len(domain),
        'num_hyphens_domain': domain.count('-'),
        'has_special_chars_domain': 1 if re.search(special_chars, domain) else 0,
        'num_special_chars_domain': len(re.findall(special_chars, domain)),
        'num_subdomains': len(subdomains),
        'avg_subdomain_length': sum(len(sub) for sub in subdomains) / len(subdomains) if subdomains else 0,
        'subdomain_complexity': len(set("".join(subdomains))) if subdomains else 0,
        'has_hyphen_subdomain': 1 if any('-' in sub for sub in subdomains) else 0,
        'has_repeated_digits_subdomain': 1 if any(re.search(r'\d{3,}', sub) for sub in subdomains) else 0,
        'path_length': len(path),
        'has_query_in_path': 1 if len(query) > 0 else 0,
        'has_fragment_in_path': 1 if len(fragment) > 0 else 0,
        'has_anchor_in_url': 1 if '#' in url else 0,
        'entropy_url': calculate_entropy(url),
        'entropy_domain': calculate_entropy(domain),
        'is_https': 1 if url.startswith('https://') else 0
    }
    return features

# --- HISTORY LOG MANAGER ---
HISTORY_FILE = "threat_log.csv"

def save_to_history(url, brand, verdict):
    new_entry = pd.DataFrame([{
        "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "Target URL": url[:50] + "..." if len(url) > 50 else url,
        "Detected Brand": brand,
        "Verdict": verdict
    }])
    if not os.path.exists(HISTORY_FILE):
        new_entry.to_csv(HISTORY_FILE, index=False)
    else:
        new_entry.to_csv(HISTORY_FILE, mode='a', header=False, index=False)

# --- UI HEADER ---
st.title("🛡️ Phish-Chaser: Multi-Modal Threat Analysis")
st.markdown("Enter a suspicious URL and upload a screenshot of the page to initiate the ensemble scan.")

# --- INPUT SECTION ---
with st.container():
    col1, col2 = st.columns([2, 1])
    with col1:
        target_url = st.text_input("🔗 Target URL", placeholder="https://suspicious-link.com/login...")
    with col2:
        uploaded_image = st.file_uploader("📸 Upload Page Screenshot", type=["png", "jpg", "jpeg"])

# --- CORE SCANNING LOGIC ---
if st.button("🚀 INITIATE THREAT SCAN", use_container_width=True):
    if not target_url or not uploaded_image:
        st.warning("⚠️ Please provide both a URL and a screenshot to begin the scan.")
    elif rf_model is None or xgb_model is None:
        st.error("⚠️ Cannot scan: Machine Learning models failed to load.")
    else:
        with st.spinner('Waking up Ensemble AI and OCR Vision Engines...'):
            
            # 1. RUN LEXICAL ENGINES
            extracted_features = extract_all_features(target_url)
            features_df = pd.DataFrame([extracted_features])
            
            # Predict Probabilities (assumes class [1] is Phishing)
            try:
                rf_prob = rf_model.predict_proba(features_df)[0][1] * 100
                xgb_prob = xgb_model.predict_proba(features_df)[0][1] * 100
            except:
                # Fallback if models use standard predict instead of predict_proba
                rf_prob = rf_model.predict(features_df)[0] * 100
                xgb_prob = xgb_model.predict(features_df)[0] * 100

            rf_verdict = "Suspicious" if rf_prob > 50 else "Safe"
            xgb_verdict = "Suspicious" if xgb_prob > 50 else "Safe"

            # 2. RUN VISION ENGINE (OCR)
            # We must pass the raw bytes directly to OCR, then reset pointer for Streamlit Image
            image_bytes = uploaded_image.getvalue()
            uploaded_image.seek(0) 
            
            predicted_brand, ocr_confidence, true_hostname, is_phish_ocr, raw_text, scan_duration = analyze_with_ocr(target_url, uploaded_image)
            uploaded_image.seek(0) # Reset pointer again for the UI image display

            # 3. COMBINED INTELLIGENCE & MASTER SCORE
            lexical_avg = (rf_prob + xgb_prob) / 2
            
            # If OCR positively identifies an unauthorized domain, that overrides lexical safe scores
            if is_phish_ocr:
                master_score = max(lexical_avg, 95.0) 
                final_verdict = "🛑 PHISHING"
            elif lexical_avg > 65.0:
                master_score = lexical_avg
                final_verdict = "🛑 PHISHING"
            else:
                master_score = lexical_avg
                final_verdict = "✅ SAFE / CLEAN"

            # Save results to dashboard log
            save_to_history(target_url, predicted_brand, final_verdict)

            # --- DISPLAY ACTIVE SCAN RESULTS ---
            st.markdown("---")
            st.subheader("📊 Active Threat Analysis Report")
            
            xgb_delta = f"-{xgb_prob:.1f}% Risk" if xgb_verdict == "Safe" else f"{xgb_prob:.1f}% Risk"
            
            # 2. Random Forest Arrow Color Logic
            rf_delta = f"-{rf_prob:.1f}% Risk" if rf_verdict == "Safe" else f"{rf_prob:.1f}% Risk"
            
            # 3. OCR Arrow Color Logic
            if predicted_brand == "Unknown":
                ocr_delta = "No Logo Found"
                ocr_color = "off" # Gray
            elif is_phish_ocr:
                ocr_delta = f"{ocr_confidence*100:.1f}% Match (Stolen)"
                ocr_color = "inverse" # Red Up Arrow
            else:
                ocr_delta = f"{ocr_confidence*100:.1f}% Match (Verified)"
                ocr_color = "normal"  # Green Up Arrow

            # --- RENDER METRICS ---
            m1, m2, m3, m4 = st.columns(4)
            m1.metric(label="XGBoost Engine", value=xgb_verdict, delta=xgb_delta, delta_color="inverse")
            m2.metric(label="Random Forest Engine", value=rf_verdict, delta=rf_delta, delta_color="inverse")
            m3.metric(label="OCR Vision (Brand)", value=predicted_brand, delta=ocr_delta, delta_color=ocr_color)
            m4.metric(label="True Hostname", value=true_hostname)

            res_col1, res_col2 = st.columns([1, 1.5])
            
            with res_col1:
                img = Image.open(uploaded_image)
                st.image(img, caption=f"Analyzed in {scan_duration:.2f}s", use_container_width=True)
                
            with res_col2:
                # Master Threat Gauge
                fig_gauge = go.Figure(go.Indicator(
                    mode = "gauge+number",
                    value = master_score,
                    domain = {'x': [0, 1], 'y': [0, 1]},
                    title = {'text': "Master Threat Score", 'font': {'size': 24}},
                    gauge = {
                        'axis': {'range': [None, 100], 'tickwidth': 1, 'tickcolor': "white"},
                        'bar': {'color': "#ff4b4b" if master_score > 65 else "#21c354"},
                        'bgcolor': "rgba(0,0,0,0)",
                        'steps': [
                            {'range': [0, 35], 'color': "rgba(33, 195, 84, 0.2)"},
                            {'range': [35, 65], 'color': "rgba(255, 165, 0, 0.2)"},
                            {'range': [65, 100], 'color': "rgba(255, 75, 75, 0.2)"}],
                    }
                ))
                fig_gauge.update_layout(height=250, margin=dict(l=10, r=10, t=40, b=10), paper_bgcolor="rgba(0,0,0,0)", font={'color': "white"})
                st.plotly_chart(fig_gauge, use_container_width=True)

                if final_verdict == "🛑 PHISHING":
                    st.error(f"**CRITICAL THREAT DETECTED**\n\nThe AI ensemble has flagged this site as malicious. Lexical risk is at **{lexical_avg:.1f}%**. " + 
                             (f"Furthermore, Vision OCR detected an unauthorized impersonation of **{predicted_brand}**." if is_phish_ocr else ""))
                else:
                    st.success("**CLEAN / AUTHORIZED**\n\nNo active threat detected. Lexical structure appears benign and vision metrics show no active brand theft.")

            # --- EXPLAINABLE AI (XAI) FORENSICS ---
            st.markdown("### 🔬 Forensic Evidence Breakdown")
            exp_col1, exp_col2 = st.columns(2)
            
            with exp_col1:
                with st.expander("🔍 View Lexical Features (Explainable AI)"):
                    st.markdown("Mathematical features extracted from the URL for the ML models:")
                    # Convert dict to a clean format for UI display
                    display_features = {"Feature": list(extracted_features.keys()), "Value": list(extracted_features.values())}
                    st.dataframe(pd.DataFrame(display_features), use_container_width=True, hide_index=True)
                    
            with exp_col2:
                with st.expander("👁️ View OCR Raw Text Dump"):
                    st.markdown("Raw spatial text extracted by the Deep Learning Vision Engine:")
                    st.code(raw_text, language="text")

st.markdown("---")

# --- DASHBOARD: STATISTICS & HISTORY ---
st.subheader("📈 SOC Dashboard: Live Threat Metrics")

dash_col1, dash_col2 = st.columns([1, 2])

# Try to load real history, otherwise fall back to empty state
try:
    df_history = pd.read_csv(HISTORY_FILE)
    phishing_count = len(df_history[df_history['Verdict'] == "🛑 PHISHING"])
    safe_count = len(df_history[df_history['Verdict'] == "✅ SAFE / CLEAN"])
except FileNotFoundError:
    df_history = pd.DataFrame(columns=["Timestamp", "Target URL", "Detected Brand", "Verdict"])
    phishing_count, safe_count = 0, 0

with dash_col1:
    if phishing_count == 0 and safe_count == 0:
        st.info("Awaiting first scan to generate metrics...")
    else:
        labels = ['🛑 Phishing Detected', '✅ Safe Sites']
        values = [phishing_count, safe_count]
        
        fig_pie = px.pie(
            names=labels, values=values, title="Real-Time Detection Ratio",
            color=labels, color_discrete_map={'🛑 Phishing Detected':'#ff4b4b', '✅ Safe Sites':'#21c354'},
            hole=0.4
        )
        fig_pie.update_layout(margin=dict(t=40, b=0, l=0, r=0), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font={'color': "white"})
        st.plotly_chart(fig_pie, use_container_width=True)

with dash_col2:
    st.markdown("**Recent Website Entries**")
    if df_history.empty:
        st.write("No scan history found. Run a scan to populate the database.")
    else:
        # Show latest scans first
        st.dataframe(df_history.iloc[::-1].head(10), use_container_width=True, hide_index=True)